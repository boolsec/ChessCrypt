# Changelog

All notable changes to **ChessCrypt** will be documented in this file.

## - 2026-12-09 `v1.2.1`
### Added
- **Changelog.md was added to the **ChessCrypt** **

### Changed
- **Minor issue regarding the chessboard figure having a same color**

## - 2026-12-09 `v1.2`
### Added
- **PGN-style formatting (`--pgn`):** Added move numbering (`1. e2e4 g8f6...`) for more realistic chess game output, with automatic cleanup during decryption.
- **Full Web UI compatibility:** Synchronized the deterministic SHA-256 move shuffling algorithm between `chesscrypt.py` and `index.html`.

### Changed
- **Stronger cryptographic parameters:** Increased random salt size from 4 bytes to **16 bytes** (128-bit) and HMAC-SHA256 authentication tag from 4 bytes to **32 bytes** (256-bit).
- **Header salt encoding:** Added deterministic key-derived move table mapping for the 16-byte salt header.

## - Initial Release `v1.0`
### Added
- Core CLI functionality (`encode` and `decode`) using Python 3.10+ standard library with zero external dependencies.
- Symmetric encryption pipeline (`PBKDF2-HMAC-SHA256` + `SHA256-CTR` + `Encrypt-then-MAC`).
- Support for text strings (`-t`), binary files (`-i`/`-o`), Unix pipes (`stdin`/`stdout`), and `--compact` output mode.
