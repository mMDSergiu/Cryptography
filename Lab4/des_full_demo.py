# EXTRA (not required): full DES encryption of one 64-bit block, step by step.
# Useful to answer the teacher's questions about the whole algorithm.
# Default example (from "The DES Algorithm Illustrated"):
#   key = 133457799BBCDFF1, message = 0123456789ABCDEF -> cipher = 85E813540F0AB405

import sys

from des_tables import PC1, PC2, SHIFTS, IP, IP_INV, E, P, S, permute, group, bits_to_hex


def xor(a, b):
    return "".join("1" if x != y else "0" for x, y in zip(a, b))


def round_keys(key_bits, show=True):
    k_plus = permute(key_bits, PC1)
    c, d = k_plus[:28], k_plus[28:]
    if show:
        print(f"K+ = {group(k_plus, 7)}")
        print(f"C0 = {c}   D0 = {d}")
    keys = []
    for i, s in enumerate(SHIFTS, start=1):
        c, d = c[s:] + c[:s], d[s:] + d[:s]          # circular left shift
        k = permute(c + d, PC2)
        keys.append(k)
        if show:
            print(f"C{i:<2}= {c}   D{i:<2}= {d}   K{i:<2}= {group(k, 6)}")
    return keys


def f_function(r, k, show=True):
    e = permute(r, E)
    x = xor(e, k)
    s_out = ""
    for j in range(8):
        b = x[j * 6:(j + 1) * 6]
        row = int(b[0] + b[5], 2)          # first and last bit -> row
        col = int(b[1:5], 2)               # middle 4 bits -> column
        s_out += f"{S[j][row][col]:04b}"
    f = permute(s_out, P)
    if show:
        print(f"   E(R)      = {group(e, 6)}")
        print(f"   K xor E(R)= {group(x, 6)}")
        print(f"   S-boxes   = {group(s_out, 4)}")
        print(f"   f = P(S)  = {group(f, 4)}")
    return f


def des_block(block_bits, keys, show=True):
    ip = permute(block_bits, IP)
    left, right = ip[:32], ip[32:]
    if show:
        print(f"IP(M) = {group(ip, 4)}")
        print(f"L0 = {left}   R0 = {right}")
    for i, k in enumerate(keys, start=1):
        if show:
            print(f"Round {i}:")
        new_right = xor(left, f_function(right, k, show))
        left, right = right, new_right
        if show:
            print(f"   L{i} = {left}   R{i} = {right}")
    pre_output = right + left                 # R16 L16 (the halves are swapped)
    return permute(pre_output, IP_INV)


def read_block(prompt):
    while True:
        text = input(prompt).strip()
        if len(text) == 16 and all(ch in "0123456789abcdefABCDEF" for ch in text):
            return f"{int(text, 16):064b}"
        if len(text) == 8 and all(32 <= ord(ch) <= 126 for ch in text):
            return "".join(f"{ord(ch):08b}" for ch in text)
        print("  Error: enter 8 ASCII characters or 16 hexadecimal digits.")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print("=== Full DES demo (one block) - press Enter for the textbook example ===")
    key_in = input("Key (8 chars or 16 hex digits) [133457799BBCDFF1]: ").strip() or "133457799BBCDFF1"
    msg_in = input("Message (8 chars or 16 hex digits) [0123456789ABCDEF]: ").strip() or "0123456789ABCDEF"
    key = f"{int(key_in, 16):064b}" if len(key_in) == 16 else "".join(f"{ord(c):08b}" for c in key_in)
    msg = f"{int(msg_in, 16):064b}" if len(msg_in) == 16 else "".join(f"{ord(c):08b}" for c in msg_in)

    print("\n--- Key schedule ---")
    keys = round_keys(key)
    print("\n--- Encryption ---")
    cipher = des_block(msg, keys)
    print(f"\nCiphertext (hex) = {bits_to_hex(cipher)}")

    plain = des_block(cipher, keys[::-1], show=False)   # decryption = same steps, keys reversed
    print(f"Decrypted again  = {bits_to_hex(plain)}  (original: {bits_to_hex(msg)})")


if __name__ == "__main__":
    main()
