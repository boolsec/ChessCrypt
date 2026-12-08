# ♟️ ChessCrypt

A lightweight CLI tool that turns arbitrary text, subnet masks, or binary files into sequences of valid-looking chess moves in UCI notation (`e2e4 g8f6 f1c4...`).

Built purely for fun as a weekend cryptographic experiment — zero external dependencies, just Python's standard library.



### **🌐 Live Demo: https://boolsec.github.io/ChessCrypt/**




## 💡 How It Works

Instead of boring Base64 or hex strings, every single byte (`0–255`) is mapped to a unique, geometrically valid chess move on an `8x8` board (selected from 1,792 possible piece moves).

Under the hood, it uses a salted symmetric pipeline:

1. **Key Derivation:** `PBKDF2-HMAC-SHA256` (100,000 iterations) derives separate encryption and authentication keys from your password and a random 4-byte salt.
2. **Stream Encryption:** Plaintext bytes are XORed with a SHA-256 CTR-mode keystream.
3. **Integrity Check:** Appends a 4-byte `HMAC-SHA256` tag (`Encrypt-then-MAC`) to detect tampering or wrong passwords before decryption.
4. **Dynamic UCI Mapping:** The 256-move alphabet is shuffled deterministically per session using the derived key, so encrypting the same message twice produces completely different chess games.

```text
[ Salt (4 moves) ] + [ Encrypted Payload (N moves) ] + [ HMAC Tag (4 moves) ]
```

## 🚀 Usage

Requires **Python 3.10+**. No `pip install` needed.

### Encode & Decode Text
```bash
# Encrypt a string
python chesscrypt.py encode -p "secret_pass" -t "255.255.255.0"
# Output: f2f7 a7d4 b1g6 h4e1 d8a5 c3f6 ...

# Compact mode (no spaces)
python chesscrypt.py encode -p "secret_pass" -t "Hello world!" --compact
# Output: c1h6e5b2g7g2a3d6f8c5b4e7...

# Decrypt back
python chesscrypt.py decode -p "secret_pass" -t "f2f7 a7d4 b1g6 h4e1 d8a5 c3f6 ..."
```

### Encode & Decode Files or Pipes
```bash
# Encrypt any file into a chess match
python chesscrypt.py encode -p "secret_pass" -i secret.pdf -o match.txt

# Restore the original file
python chesscrypt.py decode -p "secret_pass" -i match.txt -o restored.pdf

# Use via standard pipes (stdin/stdout)
echo "192.168.1.0/24" | python chesscrypt.py encode -p "secret_pass" | python chesscrypt.py decode -p "secret_pass"
```

## ⚠️ Disclaimer

This project is a fun pet-project for educational and entertainment purposes. While it uses standard cryptographic primitives (`PBKDF2`, `HMAC`, `secrets`), it is not intended to replace battle-tested tools like `age` or `GPG` for protecting critical production secrets.
