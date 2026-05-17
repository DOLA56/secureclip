# 🔒 SecureClip

> Clipboard synchronization from Android to Windows PC — end-to-end encrypted, local network only.

Copy text on your Android phone → it appears instantly in your PC clipboard. No cloud, no third party, fully private.

---

## ✨ Features

- **End-to-end encrypted** — AES-256-GCM, key never transmitted (ECDH derivation)
- **TLS 1.3 strict** — encrypted tunnel on both HTTP and WebSocket
- **Zero config** — scan QR, connect, done
- **Local only** — works on your Wi-Fi, never touches the internet
- **One session at a time** — any intruder is instantly blocked
- **Brute force protection** — 3 attempts / 60s per IP
- **Single-use token** — invalidated after each session

---

## 🏗️ Architecture

```
PC (Python)                        Android (Chrome)
──────────────────                 ─────────────────
clipboard_server.py
  │
  ├── Port 8766 HTTPS ──────────►  android.html (UI)
  └── Port 8765 WSS  ◄──────────  Encrypted clipboard data
```

---

## 🔐 Security Protocol

### What the QR code contains (public)
```
host, port, server_pubkey (P-256), challenge, TLS fingerprint (SHA-256)
```

### Handshake
```
1. Client generates ephemeral P-256 keypair
2. ECDH(client_priv, server_pub)  →  32-byte shared secret
3. HKDF-SHA256(secret, salt=challenge)  →  session_key AES-256
4. Client sends: { client_pubkey, HMAC(session_key, challenge) }
5. Server verifies HMAC  →  session established
```

### Messages
```
AES-256-GCM + random nonce  →  over WebSocket TLS 1.3
```

> ⚠️ The AES key is **never transmitted** — it is independently derived on both sides via ECDH.

---

## 📋 Requirements

### PC (Windows)
- Python 3.10+
- Dependencies:
```bash
pip install websockets cryptography qrcode[pil] pyperclip pillow
```

### Android
- Chrome (or any modern browser)
- Same Wi-Fi network as the PC

---

## 🚀 Usage

### 1. Start the server on PC

```bash
python clipboard_server.py
```

A QR code and a JSON token will appear in the terminal.

### 2. Connect Android

```
1. Open https://<PC_IP>:8766 in Chrome
2. Accept the TLS warning (self-signed cert — expected)
3. Visit https://<PC_IP>:8765 to accept the WebSocket cert
4. Paste the JSON from the terminal into the connection field
5. Click "Connect"
```

### 3. Send clipboard

Type or paste text in the Android interface → click **Send to PC** → press `Ctrl+V` on your PC.

---

## 📁 Files

| File | Role |
|---|---|
| `clipboard_server.py` | Python server — TLS, ECDH, WebSocket, clipboard |
| `android.html` | Android interface — ECDH via WebCrypto, AES-256-GCM send |

---

## ⚙️ Configuration

In `clipboard_server.py`:

```python
PORT      = 8765   # WebSocket port
HTTP_PORT = 8766   # HTTPS page port
TOKEN_EXPIRY = 3600      # Token lifetime (seconds)
MAX_PAYLOAD  = 1_000_000 # Max message size (bytes)
```

---

## 🛡️ Security Notes

- The self-signed TLS certificate is generated **in memory** and never written to disk unprotected
- All clipboard content is encrypted **before** being sent over the WebSocket
- The server only accepts **one active connection** at a time
- Rate limiting is enforced per IP address

---

## 📄 License

MIT — do whatever you want with it.

---

## 🗺️ Roadmap

- [ ] Android background service (auto-send on copy)
- [ ] Bidirectional sync (PC → Android)
- [ ] File transfer support
- [ ] Flutter native app
