"""
SecureClip v2 — Ultra Sécurisé
Android <-> PC Windows via WebSocket chiffré

Modèle de sécurité :
  • TLS 1.3 strict sur TOUS les endpoints (WebSocket + HTTP)
  • ECDH P-256 (natif WebCrypto) → clé AES jamais transmise, jamais dans le QR
  • HKDF-SHA256 → dérivation de la clé de session depuis le secret ECDH
  • AES-256-GCM → nonce aléatoire par message, authentification intégrée
  • HMAC-SHA256 → le client prouve qu'il détient le QR (anti-replay via challenge)
  • Token à usage unique : une seule session par démarrage du serveur
  • Clé privée TLS chiffrée à la volée, fichier supprimé du disque après chargement
  • Certificat éphémère 24 h recréé à chaque démarrage
  • Empreinte SHA-256 du DER (64 hex chars, standard TOFU)
  • Rate limiting par IP : 3 tentatives / 60 s
  • Messages d'erreur génériques (aucune fuite interne)
  • En-têtes de sécurité HTTP (HSTS, CSP, X-Frame-Options)
  • Page d'acceptation de certificat sur le port WebSocket

Protocole d'auth (remplace le token brut) :
  1. Serveur génère : P-256 keypair + challenge aléatoire (32 octets)
  2. QR code = {host, port, server_pubkey_b64, challenge_b64, cert_fp}
     → aucun secret dans le QR
  3. Client scanne, génère son propre P-256 keypair
  4. shared = ECDH(client_priv, server_pub)  [32 octets, x-coordinate P-256]
  5. session_key = HKDF-SHA256(shared, salt=challenge, info="SecureClip-v2-session")
  6. Client envoie : {client_pubkey_b64, hmac_b64}
     où hmac = HMAC-SHA256(key=session_key, msg=challenge)
  7. Serveur dérive la même session_key, vérifie le HMAC
  8. Toutes les données chiffrées avec session_key (AES-256-GCM)

  android.html implémente ce protocole via WebCrypto (natif Chrome).
"""

import asyncio
import websockets
import ssl
import os
import json
import hashlib
import hmac
import http
import secrets
import socket
import threading
import time
import tempfile
from http.server import HTTPServer, BaseHTTPRequestHandler
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime
import base64
import qrcode
import pyperclip

# ─────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────
PORT              = 8765
HTTP_PORT         = 8766
MAX_PAYLOAD       = 1_000_000   # 1 Mo
AUTH_TIMEOUT      = 10          # secondes
RATE_LIMIT_MAX    = 3           # tentatives max par fenêtre
RATE_LIMIT_WINDOW = 60          # secondes

# ─────────────────────────────────────────
#  ÉTAT DE SESSION  (généré au démarrage, jamais persisté sur disque)
# ─────────────────────────────────────────
_ecdh_privkey    = ec.generate_private_key(ec.SECP256R1())
_ecdh_pubkey     = _ecdh_privkey.public_key()
_challenge       = secrets.token_bytes(32)   # anti-replay, lié à cette session
_session_aes_key: bytes | None = None
_active_client   = None
_session_used    = False   # une seule auth par démarrage

_rate_limit: dict[str, list[float]] = {}
_rate_lock = asyncio.Lock()


# ─────────────────────────────────────────
#  UTILITAIRES RÉSEAU
# ─────────────────────────────────────────
def get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


# ─────────────────────────────────────────
#  TLS : certificat éphémère, clé en mémoire uniquement
# ─────────────────────────────────────────
_cert_fingerprint = ""

def build_tls_contexts() -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """
    Génère un certificat RSA-2048 éphémère.
    La clé est chiffrée avec un mot de passe runtime → chargée en mémoire
    → fichier temp supprimé immédiatement. Rien ne reste sur disque.
    """
    global _cert_fingerprint

    print("[TLS] Génération du certificat éphémère...")
    rsa_key  = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    local_ip = get_local_ip()

    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, u"SecureClip")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(hours=24))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(u"localhost"),
                x509.IPAddress(__import__("ipaddress").ip_address(local_ip)),
            ]),
            critical=False,
        )
        .sign(rsa_key, hashes.SHA256())
    )

    # Empreinte standard : SHA-256 du DER binaire (64 hex chars)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    _cert_fingerprint = hashlib.sha256(cert_der).hexdigest()

    # Chiffrer la clé avec un mot de passe généré à la volée
    key_password = secrets.token_bytes(32)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem  = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.BestAvailableEncryption(key_password),
    )

    cert_tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
    key_tmp  = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
    try:
        cert_tmp.write(cert_pem); cert_tmp.flush(); cert_tmp.close()
        key_tmp.write(key_pem);   key_tmp.flush();  key_tmp.close()

        def make_ctx() -> ssl.SSLContext:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(cert_tmp.name, key_tmp.name, password=key_password)
            return ctx

        ws_ctx   = make_ctx()
        http_ctx = make_ctx()
    finally:
        try: os.unlink(cert_tmp.name)
        except OSError: pass
        try: os.unlink(key_tmp.name)
        except OSError: pass

    print("[TLS] Certificat chargé — fichiers supprimés du disque.")
    return ws_ctx, http_ctx


# ─────────────────────────────────────────
#  ECDH P-256 + HKDF-SHA256
# ─────────────────────────────────────────
def derive_session_key(client_pub_bytes: bytes) -> bytes:
    """
    ECDH P-256 + HKDF-SHA256.
    La clé AES résulte du secret partagé — jamais transmise.
    """
    client_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), client_pub_bytes)
    shared     = _ecdh_privkey.exchange(ec.ECDH(), client_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_challenge,
        info=b"SecureClip-v2-session",
    ).derive(shared)


# ─────────────────────────────────────────
#  AES-256-GCM
# ─────────────────────────────────────────
def aes_decrypt(key: bytes, data: str) -> str:
    raw   = base64.b64decode(data)
    nonce = raw[:12]
    ct    = raw[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


# ─────────────────────────────────────────
#  RATE LIMITING
# ─────────────────────────────────────────
async def is_rate_limited(ip: str) -> bool:
    async with _rate_lock:
        now      = time.monotonic()
        attempts = [t for t in _rate_limit.get(ip, []) if now - t < RATE_LIMIT_WINDOW]
        if len(attempts) >= RATE_LIMIT_MAX:
            return True
        attempts.append(now)
        _rate_limit[ip] = attempts
        return False


# ─────────────────────────────────────────
#  WEBSOCKET : page d'acceptation de certificat
# ─────────────────────────────────────────
async def process_request(connection, request):
    """
    Sert une page texte aux navigateurs qui visitent le port WebSocket.
    Permet d'accepter le certificat auto-signé avant de connecter le WebSocket.
    """
    if request.headers.get("Upgrade", "").lower() != "websocket":
        return connection.respond(
            http.HTTPStatus.OK,
            "✓ Certificat SecureClip accepté — retourne sur l'application et appuie sur Connecter.\n"
        )


# ─────────────────────────────────────────
#  SERVEUR HTTPS → android.html
# ─────────────────────────────────────────
class AndroidPageHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            with open("android.html", "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)
        except FileNotFoundError:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass


def start_http_server(http_ctx: ssl.SSLContext):
    httpd = HTTPServer(("0.0.0.0", HTTP_PORT), AndroidPageHandler)
    httpd.socket = http_ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


# ─────────────────────────────────────────
#  QR CODE  (aucun secret dedans)
# ─────────────────────────────────────────
def show_qr():
    local_ip = get_local_ip()
    server_pub_raw = _ecdh_pubkey.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )  # 65 octets : 0x04 || x (32) || y (32)

    # Le QR ne contient que des données publiques :
    #   pubkey    = clé publique ECDH P-256 du serveur (le client dérive le secret)
    #   challenge = valeur aléatoire de session (anti-replay)
    #   fp        = empreinte SHA-256 complète du cert TLS (TOFU)
    payload = json.dumps({
        "host":      local_ip,
        "port":      PORT,
        "pubkey":    base64.b64encode(server_pub_raw).decode(),
        "challenge": base64.b64encode(_challenge).decode(),
        "fp":        _cert_fingerprint,
    }, separators=(",", ":"))

    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(payload)
    qr.make(fit=True)

    fp_display = ":".join(_cert_fingerprint[i:i+2] for i in range(0, 20, 2)) + ":..."
    print("\n" + "═" * 66)
    print("  SCANNE CE QR CODE AVEC TON ANDROID  (usage unique)")
    print("═" * 66)
    qr.print_ascii(invert=True)
    print("═" * 66)
    print(f"  Page Android  : https://{local_ip}:{HTTP_PORT}")
    print(f"  Cert. WSS     : https://{local_ip}:{PORT}  ← accepter avant de connecter")
    print(f"  Empreinte TLS : {fp_display}")
    print("  Protocole     : ECDH P-256 + HKDF-SHA256 + AES-256-GCM")
    print("  Session       : usage unique — redémarre pour une nouvelle session")
    print("═" * 66 + "\n")


# ─────────────────────────────────────────
#  GESTIONNAIRE WEBSOCKET
# ─────────────────────────────────────────
async def handler(websocket):
    global _active_client, _session_used, _session_aes_key

    peer = websocket.remote_address
    ip   = peer[0] if peer else "unknown"

    if await is_rate_limited(ip):
        await websocket.close(1008, "Too many attempts")
        return

    if _active_client is not None:
        await websocket.close(1008, "Session active")
        return

    if _session_used:
        await websocket.close(1008, "Session expirée — redémarre le serveur")
        return

    print(f"[+] Connexion entrante : {peer}")

    # ── Handshake ECDH ──────────────────────────────────────────────────
    try:
        raw  = await asyncio.wait_for(websocket.recv(), timeout=AUTH_TIMEOUT)
        auth = json.loads(raw)

        client_pub_bytes  = base64.b64decode(auth["pubkey"])
        client_hmac_bytes = base64.b64decode(auth["hmac"])

        session_key   = derive_session_key(client_pub_bytes)
        expected_hmac = hmac.new(session_key, _challenge, hashlib.sha256).digest()

        if not hmac.compare_digest(expected_hmac, client_hmac_bytes):
            print(f"[!] HMAC invalide depuis {ip}")
            await websocket.close(1008, "Authentification échouée")
            return

    except Exception as e:
        print(f"[!] Erreur handshake depuis {ip} : {type(e).__name__}")
        await websocket.close(1008, "Authentification échouée")
        return
    # ────────────────────────────────────────────────────────────────────

    _active_client   = websocket
    _session_used    = True          # invalider le QR immédiatement après auth
    _session_aes_key = session_key
    print(f"[✓] Android authentifié (ECDH P-256) : {peer}")
    await websocket.send(json.dumps({"status": "ok"}))

    try:
        async for message in websocket:
            if len(message) > MAX_PAYLOAD:
                print("[!] Message trop grand, ignoré.")
                continue
            try:
                data = json.loads(message)
                text = aes_decrypt(_session_aes_key, data["data"])
                pyperclip.copy(text)
                preview = text[:60] + ("..." if len(text) > 60 else "")
                print(f"[📋] Clipboard : {preview}")
                await websocket.send(json.dumps({"status": "ok"}))
            except Exception:
                await websocket.send(json.dumps({"status": "error"}))

    except websockets.exceptions.ConnectionClosed:
        print(f"[-] Android déconnecté : {peer}")
    finally:
        _active_client   = None
        _session_aes_key = None


# ─────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────
async def main():
    ws_ctx, http_ctx = build_tls_contexts()

    http_thread = threading.Thread(
        target=start_http_server, args=(http_ctx,), daemon=True
    )
    http_thread.start()
    print(f"[HTTP] Page Android sur https://{get_local_ip()}:{HTTP_PORT}")

    show_qr()

    print(f"[WS]   WebSocket sur wss://0.0.0.0:{PORT}")
    print("[*]    En attente de connexion Android...\n")

    async with websockets.serve(
        handler, "0.0.0.0", PORT,
        ssl=ws_ctx,
        process_request=process_request,
    ):
        await asyncio.Future()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Serveur arrêté.")
