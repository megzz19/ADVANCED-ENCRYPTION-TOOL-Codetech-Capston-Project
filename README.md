# 🔐 CipherVault

> **Military-grade AES-256-GCM file encryption — 100% client-side, zero uploads.**

CipherVault is a blazing-fast, browser-based file encryption and decryption tool. It uses the native **Web Crypto API** to encrypt any file with **AES-256-GCM**, one of the strongest encryption standards available today. Your files **never leave your device** — there's no server, no cloud, and no tracking.

---

## ✨ Features

| Feature | Details |
|---|---|
| 🔒 **AES-256-GCM** | Authenticated encryption with integrity verification |
| 🔑 **PBKDF2-SHA256** | Password-based key derivation with 100,000 iterations |
| 🎲 **Random Salt + IV** | Cryptographically random 16-byte salt and 12-byte IV per operation |
| 🖥️ **100% Client-Side** | Zero server contact — everything runs in your browser |
| 📁 **Any File Type** | Encrypt images, documents, archives, binaries — anything |
| 🖱️ **Drag & Drop** | Drop files directly onto the interface |
| 📋 **Clipboard Paste** | Paste a copied file directly with `Ctrl+V` |
| 💪 **Password Strength Meter** | Real-time visual feedback on passphrase strength |
| 🎨 **Premium Dark UI** | Glassmorphism design with smooth animations |

---

## 🖼️ Preview

```
┌─────────────────────────────────────────────┐
│  🔐  CipherVault                            │
│  Military-grade AES-256-GCM encryption      │
│                                             │
│  [ Encrypt ]  [ Decrypt ]                   │
│                                             │
│  ┌─────────────────────────────────────┐   │
│  │   ☁  Drop your file here            │   │
│  │      or click to browse             │   │
│  └─────────────────────────────────────┘   │
│                                             │
│  Password: ••••••••••••                     │
│  ████████████░░░  Strong                    │
│                                             │
│  [ 🔒  Encrypt file.pdf ]                  │
└─────────────────────────────────────────────┘
```

---

## 🚀 Getting Started

CipherVault requires **no installation, no dependencies, and no build step.** It's pure HTML, CSS, and JavaScript.

### Option 1 — Open Directly (Recommended)

```bash
# Clone the repository
git clone https://github.com/your-username/ciphervault.git

# Navigate into the project folder
cd ciphervault

# Open index.html in your browser
start index.html        # Windows
open index.html         # macOS
xdg-open index.html     # Linux
```

### Option 2 — Use a Local Server (Optional)

If you prefer serving over HTTP (e.g., for stricter CORS policies):

```bash
# Using Python
python -m http.server 8080

# Using Node.js (npx)
npx serve .
```

Then visit `http://localhost:8080` in your browser.

---

## 🛠️ How to Use

### Encrypting a File

1. Make sure **Encrypt** mode is selected (default).
2. **Drop** your file onto the drop zone, or **click** to browse.
3. Enter a strong **passphrase** and confirm it.
4. Click **🔒 Encrypt**. A `.cvault` file will be downloaded automatically.

### Decrypting a File

1. Switch to **Decrypt** mode using the toggle at the top.
2. Drop or select the `.cvault` file you want to decrypt.
3. Enter the **same passphrase** used during encryption.
4. Click **🔓 Decrypt**. The original file will be downloaded.

> ⚠️ **Keep your passphrase safe.** There is no password recovery mechanism. If you lose your passphrase, the encrypted file cannot be recovered.

---

## 🔬 Technical Architecture

### Encryption Output Format

Every encrypted file follows this binary layout:

```
┌──────────────┬──────────────────┬──────────────────┬──────────────────────────────┐
│  Magic (4 B) │   Salt (16 B)    │    IV (12 B)     │  Ciphertext + Auth Tag (N B) │
│  "CV1\0"     │  Random (PBKDF2) │  Random (AES-GCM)│  AES-256-GCM output          │
└──────────────┴──────────────────┴──────────────────┴──────────────────────────────┘
                                                        ↑ Auth tag is last 16 bytes
```

**Total header overhead:** 32 bytes per file.

### Cryptographic Parameters

```
Algorithm  : AES-256-GCM (Galois/Counter Mode)
Key Size   : 256 bits
IV Size    : 96 bits (12 bytes) — randomly generated per file
KDF        : PBKDF2
Hash       : SHA-256
Iterations : 100,000
Salt Size  : 128 bits (16 bytes) — randomly generated per file
Auth Tag   : 128 bits (16 bytes) — appended by AES-GCM automatically
API        : window.crypto.subtle (W3C Web Cryptography API)
```

### Why AES-GCM?

AES-GCM is an **authenticated encryption** mode. This means:
- It provides **confidentiality** (no one can read your file without the key).
- It provides **integrity** — if anyone tampers with the encrypted file, decryption will fail.
- A wrong password will produce a controlled error, not garbled output.

---

## 📁 Project Structure

```
ciphervault/
├── index.html   # Application UI structure & markup
├── style.css    # Premium dark-mode design system
└── app.js       # Cryptographic engine & UI controller
```

---

## 🌐 Browser Compatibility

CipherVault uses the **W3C Web Cryptography API**, which is supported in all modern browsers.

| Browser | Support |
|---|---|
| Chrome / Edge | ✅ Full support |
| Firefox | ✅ Full support |
| Safari 15+ | ✅ Full support |
| Opera | ✅ Full support |
| IE 11 | ❌ Not supported |

> **Requires HTTPS or `localhost`** for `crypto.subtle` to be available in some browsers. Opening directly from the filesystem (`file://`) works in Chrome and Firefox without any server.

---

## 🔒 Security Notes

- **No data is ever transmitted.** All encryption and decryption runs entirely in your browser's JavaScript engine.
- **Random salt & IV per operation** — encrypting the same file twice with the same password produces completely different ciphertexts.
- **PBKDF2 with 100,000 iterations** slows down brute-force attacks against your passphrase.
- **AES-GCM authentication tag** ensures the ciphertext hasn't been tampered with.
- This tool is intended for personal data protection. For compliance use cases (HIPAA, PCI-DSS, etc.), consult a qualified security professional.

---

## 🤝 Contributing

Contributions are welcome! Here's how to get started:

```bash
# 1. Fork the repository on GitHub
# 2. Clone your fork
git clone https://github.com/your-username/ciphervault.git

# 3. Create a feature branch
git checkout -b feature/my-new-feature

# 4. Make your changes, then commit
git commit -m "feat: add my new feature"

# 5. Push and open a Pull Request
git push origin feature/my-new-feature
```

---

## 📜 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgements

- [W3C Web Cryptography API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)
- [AES-GCM on Wikipedia](https://en.wikipedia.org/wiki/Galois/Counter_Mode)
- [PBKDF2 on Wikipedia](https://en.wikipedia.org/wiki/PBKDF2)
- Inspired by the open-source security community's push for accessible, private-by-default tools.

---

<div align="center">

**Built with ❤️ using the native Web Crypto API.**
**No server. No tracking. No nonsense.**

</div>
