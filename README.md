# ♟ ChessCrypt `1.2.1`

A lightweight CLI tool that converts text or binary data into UCI chess move sequences. Built as a zero-dependency Python weekend project.

### **🌐 Live Demo: https://boolsec.github.io/ChessCrypt/**

## 💡 How It Works
Bytes (`0–255`) are mapped to valid chess moves using a symmetric cryptographic pipeline:
1. **Key Derivation:** `PBKDF2-HMAC-SHA256` (100,000 iterations) with a 16-byte salt.
2. **Encryption:** CTR-mode stream cipher via `SHA-256`.
3. **Authentication:** Appends an `HMAC-SHA256` tag (*Encrypt-then-MAC*).
4. **Shuffling:** The move alphabet is dynamically randomized per session using the derived key.

## 🚀 Usage
Requires **Python 3.10+** (standard library only).

* **Encrypt text:** `python chesscrypt.py encode -p "password" -t "data"`
* **Compact format:** `--compact` (removes spaces)
* **PGN style:** `--pgn` (adds move numbers like `1. e2e4`)
* **Decrypt text:** `python chesscrypt.py decode -p "password" -t "..."`
* **Files & Pipes:** Supports `-i`/`-o` flags for files or standard stdin/stdout streaming.

## ⚠ Disclaimer
Created for educational and entertainment purposes. Not a substitute for production-grade tools like GPG or `age`.
