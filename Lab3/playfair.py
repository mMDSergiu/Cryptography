# Lab 3 - Task 3.1: Playfair cipher for the Romanian alphabet (31 letters)
#
# The Romanian alphabet has 31 letters, which does not fit a square matrix.
# As suggested in the lab sheet, J is replaced by I, so 30 letters remain
# and they fill a 5 x 6 matrix exactly.

import sys

# the 31 letters of the Romanian alphabet, in order
ALPHABET = list("AĂÂBCDEFGHIÎJKLMNOPQRSȘTȚUVWXYZ")
LOWER = list("aăâbcdefghiîjklmnopqrsștțuvwxyz")

# map every accepted character to its uppercase letter
TO_UPPER = {low: up for low, up in zip(LOWER, ALPHABET)}
TO_UPPER.update({up: up for up in ALPHABET})
# Ș and Ț are sometimes typed with a cedilla (Ş, Ţ): treat them as the same letter
TO_UPPER.update({"Ş": "Ș", "ş": "Ș", "Ţ": "Ț", "ţ": "Ț"})

ROWS, COLS = 5, 6
MATRIX_LETTERS = [ch for ch in ALPHABET if ch != "J"]   # 30 letters
KEY_MIN_LEN = 7
FILLER = "X"        # inserted between two equal letters / added at the end
FILLER_2 = "Q"      # used when the letter itself is X

ALLOWED_MSG = "Allowed: Romanian letters A-Z, a-z, Ă Â Î Ș Ț, ă â î ș ț (spaces are ignored)."


def normalize(text):
    """Remove spaces, convert to uppercase, replace J with I.
    Returns (clean_text, None) or (None, bad_character)."""
    result = []
    for ch in text:
        if ch == " ":
            continue
        if ch not in TO_UPPER:
            return None, ch
        letter = TO_UPPER[ch]
        result.append("I" if letter == "J" else letter)
    return "".join(result), None


def build_matrix(key):
    """Key letters first (without repeats), then the rest of the alphabet."""
    order = []
    for letter in key + "".join(MATRIX_LETTERS):
        if letter not in order:
            order.append(letter)
    matrix = [order[r * COLS:(r + 1) * COLS] for r in range(ROWS)]
    position = {matrix[r][c]: (r, c) for r in range(ROWS) for c in range(COLS)}
    return matrix, position


def make_pairs(text):
    """Split the message into pairs. Two equal letters never stay in the same
    pair (a filler is inserted between them); an odd length gets a filler at the end."""
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        if i + 1 < len(text) and text[i + 1] != a:
            pairs.append(a + text[i + 1])
            i += 2
        else:  # equal letters or last single letter
            pairs.append(a + (FILLER if a != FILLER else FILLER_2))
            i += 1
    return pairs


def transform_pair(pair, position, matrix, direction):
    """direction = +1 for encryption, -1 for decryption."""
    (r1, c1), (r2, c2) = position[pair[0]], position[pair[1]]
    if r1 == r2:                      # same row -> move right/left
        return matrix[r1][(c1 + direction) % COLS] + matrix[r2][(c2 + direction) % COLS], "same row"
    if c1 == c2:                      # same column -> move down/up
        return matrix[(r1 + direction) % ROWS][c1] + matrix[(r2 + direction) % ROWS][c2], "same column"
    # rectangle -> each letter takes the column of the other one
    return matrix[r1][c2] + matrix[r2][c1], "rectangle"


def encrypt(text, key, verbose=False):
    matrix, position = build_matrix(key)
    pairs = make_pairs(text)
    result = []
    for p in pairs:
        out, rule = transform_pair(p, position, matrix, +1)
        if verbose:
            print(f"    {p} -> {out}   ({rule})")
        result.append(out)
    return pairs, "".join(result)


def decrypt(cipher, key, verbose=False):
    matrix, position = build_matrix(key)
    pairs = [cipher[i:i + 2] for i in range(0, len(cipher), 2)]
    result = []
    for p in pairs:
        out, rule = transform_pair(p, position, matrix, -1)
        if verbose:
            print(f"    {p} -> {out}   ({rule})")
        result.append(out)
    return pairs, "".join(result)


def print_matrix(matrix):
    print("Encryption matrix (5 x 6):")
    for row in matrix:
        print("    " + "  ".join(row))


# ---------- reading input from the keyboard ----------

def read_choice(prompt, options):
    while True:
        value = input(prompt).strip()
        if value in options:
            return value
        print(f"  Error: choose one of: {', '.join(options)}.")


def read_text(prompt, min_len=1, what="text"):
    while True:
        text, bad = normalize(input(prompt))
        if bad is not None:
            print(f"  Error: character '{bad}' is not allowed.\n  {ALLOWED_MSG}")
        elif len(text) < min_len:
            print(f"  Error: the {what} must contain at least {min_len} letters (you entered {len(text)}).")
        else:
            return text


def read_cipher(prompt):
    while True:
        text = read_text(prompt, what="cryptogram")
        if len(text) % 2 != 0:
            print("  Error: a Playfair cryptogram always has an even number of letters.")
        elif any(text[i] == text[i + 1] for i in range(0, len(text), 2)):
            print("  Error: a pair of the cryptogram cannot contain two equal letters.")
        else:
            return text


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    while True:
        print("\n=== Playfair cipher (Romanian alphabet, 5 x 6 matrix, J = I) ===")
        print("1 - Encrypt")
        print("2 - Decrypt")
        print("0 - Exit")
        op = read_choice("Choose: ", ["0", "1", "2"])
        if op == "0":
            break
        key = read_text(f"Enter the key (at least {KEY_MIN_LEN} letters): ", KEY_MIN_LEN, "key")
        matrix, _ = build_matrix(key)
        print_matrix(matrix)

        if op == "1":
            message = read_text("Enter the message: ")
            print(f"Prepared message:  {message}")
            print("Pairs and rules:")
            pairs, cipher = encrypt(message, key, verbose=True)
            print(f"Pairs:             {' '.join(pairs)}")
            print(f"Cryptogram:        {cipher}")
        else:
            cipher = read_cipher("Enter the cryptogram: ")
            print("Pairs and rules:")
            pairs, message = decrypt(cipher, key, verbose=True)
            print(f"Decrypted message: {message}")
            print("(Remove the filler letters X/Q and add spaces manually.)")


if __name__ == "__main__":
    main()
