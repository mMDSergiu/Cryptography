# Lab 4 - Task 2.1
# Given the DES key (8 characters), determine K+.
#
# K+ is obtained by applying the permutation PC-1 to the 64-bit key.
# PC-1 keeps 56 bits and drops the 8 parity bits (positions 8, 16, ..., 64).

import secrets
import string
import sys

from des_tables import PC1, permute, print_table, group, bits_to_hex

PRINTABLE = string.ascii_letters + string.digits + string.punctuation


def key_from_text(text):
    """8 ASCII characters -> 64-bit string."""
    return "".join(f"{ord(ch):08b}" for ch in text)


def compute_k_plus(key_bits, key_text=None):
    """Print every step and return K+ (56-bit string)."""
    if key_text:
        print("\nStep 1. The 8 characters of the key are converted to ASCII codes (8 bits each):")
    else:
        print("\nStep 1. The key is given in hexadecimal: every 2 hex digits = 1 byte (8 bits):")
    print("    #  char  dec  hex  binary")
    for i in range(8):
        byte = key_bits[i * 8:(i + 1) * 8]
        ch = key_text[i] if key_text else "-"
        print(f"    {i + 1}   {ch:>2}  {int(byte, 2):4d}   {int(byte, 2):02X}   {byte}")

    print("\nStep 2. The 64-bit key K (bits are numbered 1..64 from left to right):")
    print(f"    K       = {group(key_bits, 8)}")
    print(f"    K (hex) = {bits_to_hex(key_bits)}")

    print("\nStep 3. The permutation table PC-1 (8 rows x 7 columns = 56 positions):")
    print_table(PC1, 7)
    parity = [key_bits[p - 1] for p in range(8, 65, 8)]
    print("    The bits 8, 16, 24, 32, 40, 48, 56, 64 of K are not in PC-1 (parity bits).")
    print(f"    Their values {' '.join(parity)} are dropped.")

    print("\nStep 4. Apply PC-1: bit i of K+ = bit PC1[i] of K  (row by row):")
    k_plus = permute(key_bits, PC1)
    for r in range(8):
        positions = PC1[r * 7:(r + 1) * 7]
        chosen = k_plus[r * 7:(r + 1) * 7]
        pos_text = " ".join(f"{p:2d}" for p in positions)
        print(f"    row {r + 1}: K bits [{pos_text}] -> {chosen}")

    print("\nStep 5. Result:")
    print(f"    K+       = {group(k_plus, 7)}   (56 bits)")
    print(f"    K+ (hex) = {bits_to_hex(k_plus)}")
    print(f"    (K+ is then split into C0 = {k_plus[:28]} and D0 = {k_plus[28:]})")
    return k_plus


def read_key_text():
    while True:
        text = input("Enter the key (exactly 8 ASCII characters): ")
        bad = [ch for ch in text if ch not in PRINTABLE and ch != " "]
        if bad:
            print(f"  Error: character '{bad[0]}' is not a printable ASCII character (codes 32-126).")
        elif len(text) != 8:
            print(f"  Error: the key must have exactly 8 characters (you entered {len(text)}).")
        else:
            return text


def read_key_hex():
    while True:
        text = input("Enter the key in hexadecimal (exactly 16 hex digits): ").strip().upper()
        if len(text) != 16 or any(ch not in "0123456789ABCDEF" for ch in text):
            print("  Error: enter exactly 16 characters from 0-9 and A-F.")
        else:
            return text


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    while True:
        print("\n=== DES - Task 2.1: determine K+ from the key ===")
        print("1 - Enter the key (8 characters)")
        print("2 - Generate a random key")
        print("3 - Enter the key in hexadecimal (16 hex digits)")
        print("0 - Exit")
        choice = input("Choose: ").strip()
        if choice == "0":
            break
        if choice == "1":
            text = read_key_text()
            compute_k_plus(key_from_text(text), text)
        elif choice == "2":
            text = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(8))
            print(f"Generated key: {text}")
            compute_k_plus(key_from_text(text), text)
        elif choice == "3":
            hex_key = read_key_hex()
            compute_k_plus(f"{int(hex_key, 16):064b}")
        else:
            print("  Error: choose 0, 1, 2 or 3.")


if __name__ == "__main__":
    main()
