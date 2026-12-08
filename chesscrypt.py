#!/usr/bin/env python3
"""
ChessCrypt v1.0 — криптографический CLI-энкодер, превращающий данные в шахматные ходы (UCI).
Схема: PBKDF2-HMAC-SHA256 + SHA256-CTR + Encrypt-then-MAC + динамический маппинг в 256 UCI-ходов.
"""

import argparse
import hashlib
import hmac
import secrets
import sys
from pathlib import Path

FILES = "abcdefgh"
RANKS = "12345678"
SALT_SIZE = 16  # 4 байта = 4 первых хода (случайная соль)
MAC_SIZE = 32   # 4 байта = 4 финальных хода (контроль целостности)

def generate_valid_uci_moves() -> list[str]:
    """Генерирует все геометрически легальные ходы на шахматной доске 8x8 (1456 вариантов)."""
    moves = set()
    for f1 in range(8):
        for r1 in range(8):
            for f2 in range(8):
                for r2 in range(8):
                    if f1 == f2 and r1 == r2:
                        continue
                    df = abs(f1 - f2)
                    dr = abs(r1 - r2)
                    if df == 0 or dr == 0 or df == dr or (df == 1 and dr == 2) or (df == 2 and dr == 1):
                        moves.add(f"{FILES[f1]}{RANKS[r1]}{FILES[f2]}{RANKS[r2]}")
    return sorted(moves)

ALL_UCI_MOVES = generate_valid_uci_moves()

def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """Вырабатывает независимые ключи шифрования и аутентификации через PBKDF2."""
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations=100_000,
        dklen=64,
    )
    return dk[:32], dk[32:]

def generate_keystream(enc_key: bytes, length: int) -> bytes:
    """Генерирует криптографическую гамму заданной длины (CTR-режим на базе SHA-256)."""
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hashlib.sha256(enc_key + counter.to_bytes(8, "big")).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])

def get_move_table(seed_bytes: bytes) -> list[str]:
    """Выбирает и перемешивает 256 уникальных UCI-ходов (100% совместимо с Web UI)."""
    pool = ALL_UCI_MOVES.copy()
    state = hashlib.sha256(seed_bytes).digest()
    state_idx = 0

    def next_uint32() -> int:
        nonlocal state, state_idx
        if state_idx + 4 > 32:
            state = hashlib.sha256(state).digest()
            state_idx = 0
        val = int.from_bytes(state[state_idx : state_idx + 4], "big")
        state_idx += 4
        return val

    for i in range(len(pool) - 1, 0, -1):
        r = next_uint32()
        j = r % (i + 1)
        pool[i], pool[j] = pool[j], pool[i]

    return pool[:256]

def encrypt_bytes(data: bytes, password: str, compact: bool = False) -> str:
    """Шифрует произвольные байты и возвращает строку шахматных ходов."""
    salt = secrets.token_bytes(SALT_SIZE)
    header_key, _ = derive_keys(password, b"chesscrypt_salt_header")
    enc_key, mac_key = derive_keys(password, salt)

    keystream = generate_keystream(enc_key, len(data))
    ciphertext = bytes(p ^ k for p, k in zip(data, keystream))
    mac_tag = hmac.new(mac_key, salt + ciphertext, hashlib.sha256).digest()[:MAC_SIZE]

    header_table = get_move_table(header_key)
    body_table = get_move_table(enc_key)

    moves = [header_table[b] for b in salt] + [body_table[b] for b in (ciphertext + mac_tag)]
    return "".join(moves) if compact else " ".join(moves)

def decrypt_bytes(cipher_text: str, password: str) -> bytes:
    """Проверяет целостность шахматной партии и расшифровывает исходные байты."""
    clean = "".join(cipher_text.split())
    if len(clean) % 4 != 0:
        raise ValueError("Некорректная длина шифртекста: число символов должно быть кратно 4.")

    moves = [clean[i : i + 4] for i in range(0, len(clean), 4)]
    if len(moves) < SALT_SIZE + MAC_SIZE:
        raise ValueError("Шифртекст поврежден или слишком короткий.")

    # 1. Извлекаем соль из первых 4 ходов
    header_key, _ = derive_keys(password, b"chesscrypt_salt_header")
    header_reverse = {m: idx for idx, m in enumerate(get_move_table(header_key))}
    try:
        salt = bytes(header_reverse[m] for m in moves[:SALT_SIZE])
    except KeyError as e:
        raise ValueError(f"Неверный пароль или поврежденный заголовок партии (ход {e}).")

    # 2. Восстанавливаем ключи и проверяем целостность (HMAC) до расшифровки
    enc_key, mac_key = derive_keys(password, salt)
    body_reverse = {m: idx for idx, m in enumerate(get_move_table(enc_key))}
    try:
        body_bytes = bytes(body_reverse[m] for m in moves[SALT_SIZE:])
    except KeyError as e:
        raise ValueError(f"Неверный пароль или неизвестный ход в партии ({e}).")

    ciphertext, received_mac = body_bytes[:-MAC_SIZE], body_bytes[-MAC_SIZE:]
    expected_mac = hmac.new(mac_key, salt + ciphertext, hashlib.sha256).digest()[:MAC_SIZE]

    if not hmac.compare_digest(received_mac, expected_mac):
        raise ValueError("Ошибка целостности (HMAC): неверный пароль или данные были изменены!")

    # 3. Расшифровываем данные
    keystream = generate_keystream(enc_key, len(ciphertext))
    return bytes(c ^ k for c, k in zip(ciphertext, keystream))

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="chesscrypt",
        description="Криптографический энкодер данных в шахматные ходы (UCI-нотация).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Команда encode
    enc_parser = subparsers.add_parser("encode", help="Зашифровать текст, файл или stdin в шахматные ходы")
    enc_parser.add_argument("-p", "--password", required=True, help="Секретный пароль")
    enc_group = enc_parser.add_mutually_exclusive_group(required=False)
    enc_group.add_argument("-t", "--text", help="Текст для шифрования")
    enc_group.add_argument("-i", "--input", type=Path, help="Путь к входному файлу")
    enc_parser.add_argument("-o", "--output", type=Path, help="Путь для сохранения результата")
    enc_parser.add_argument("--compact", action="store_true", help="Вывод без пробелов (e2e4g8f6...)")

    # Команда decode
    dec_parser = subparsers.add_parser("decode", help="Расшифровать шахматные ходы обратно")
    dec_parser.add_argument("-p", "--password", required=True, help="Секретный пароль")
    dec_group = dec_parser.add_mutually_exclusive_group(required=False)
    dec_group.add_argument("-t", "--text", help="Строка с шахматными ходами")
    dec_group.add_argument("-i", "--input", type=Path, help="Путь к файлу с ходами")
    dec_parser.add_argument("-o", "--output", type=Path, help="Путь для сохранения расшифрованного файла")

    args = parser.parse_args()

    try:
        if args.command == "encode":
            if args.text is not None:
                raw_data = args.text.encode("utf-8")
            elif args.input is not None:
                raw_data = args.input.read_bytes()
            elif not sys.stdin.isatty():
                raw_data = sys.stdin.buffer.read()
            else:
                raise ValueError("Укажите источник данных через -t, -i или передайте через stdin.")

            result = encrypt_bytes(raw_data, args.password, compact=args.compact)
            if args.output:
                args.output.write_text(result, encoding="utf-8")
                print(f"[+] Зашифровано и сохранено в {args.output}")
            else:
                print(result)

        elif args.command == "decode":
            if args.text is not None:
                cipher_str = args.text
            elif args.input is not None:
                cipher_str = args.input.read_text(encoding="utf-8")
            elif not sys.stdin.isatty():
                cipher_str = sys.stdin.read()
            else:
                raise ValueError("Укажите шифртекст через -t, -i или передайте через stdin.")

            decrypted = decrypt_bytes(cipher_str, args.password)
            if args.output:
                args.output.write_bytes(decrypted)
                print(f"[+] Расшифровано и сохранено в {args.output}")
            else:
                try:
                    print(decrypted.decode("utf-8"))
                except UnicodeDecodeError:
                    sys.stdout.buffer.write(decrypted)

    except Exception as exc:
        print(f"[-] Ошибка: {exc}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
