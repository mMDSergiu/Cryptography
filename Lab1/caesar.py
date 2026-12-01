#Lab 1 - Cifrul Cezar pentru alfabetul roman
#1.1 - cifrul Cezar simplu (o cheie)
#1.2 - cifrul Cezar cu permutare (cheie numerica + cuvant cheie)

import sys

#alfabetul roman, 31 litere; pozitia in lista = codul literei (tabelul 2)
ALPHABET = [
    "A", "Ă", "Â", "B", "C", "D", "E", "F", "G", "H", "I", "Î", "J", "K", "L", "M",
    "N", "O", "P", "Q", "R", "S", "Ș", "T", "Ț", "U", "V", "W", "X", "Y", "Z",
]
N = len(ALPHABET)

LOWER = [
    "a", "ă", "â", "b", "c", "d", "e", "f", "g", "h", "i", "î", "j", "k", "l", "m",
    "n", "o", "p", "q", "r", "s", "ș", "t", "ț", "u", "v", "w", "x", "y", "z",
]

#tabel pt litere mari, ca sa nu depind de upper()
TO_UPPER = {low: up for low, up in zip(LOWER, ALPHABET)}
TO_UPPER.update({up: up for up in ALPHABET})
#unele tastaturi scriu S si T cu sedila, le tratez ca Ș si Ț
TO_UPPER.update({"Ş": "Ș", "ş": "Ș", "Ţ": "Ț", "ţ": "Ț"})

KEY_MIN, KEY_MAX = 1, N - 1
KEYWORD_MIN_LEN = 7


def normalize(text):
    #scoate spatiile si face totul cu majuscule
    #daca gaseste un caracter gresit il intoarce ca sa-l afisez
    result = []
    for ch in text:
        if ch == " ":
            continue
        if ch not in TO_UPPER:
            return None, ch
        result.append(TO_UPPER[ch])
    return "".join(result), None


def build_permuted_alphabet(keyword):
    #intai literele din cuvantul cheie (fara repetari), apoi restul alfabetului
    permuted = []
    for letter in keyword + "".join(ALPHABET):
        if letter not in permuted:
            permuted.append(letter)
    return permuted


def shift_text(text, key, alphabet):
    code = {letter: i for i, letter in enumerate(alphabet)}
    #% in python da mereu rezultat pozitiv, deci merge si cu cheie negativa
    return "".join(alphabet[(code[letter] + key) % N] for letter in text)


def encrypt(text, key, alphabet=ALPHABET):
    return shift_text(text, key, alphabet)


def decrypt(text, key, alphabet=ALPHABET):
    return shift_text(text, -key, alphabet)


#citire date de la tastatura

def read_choice(prompt, options):
    while True:
        value = input(prompt).strip()
        if value in options:
            return value
        print(f"  Eroare: alegeți una dintre opțiunile: {', '.join(options)}.")


def read_key():
    while True:
        value = input(f"Introduceți cheia k1 (număr întreg între {KEY_MIN} și {KEY_MAX}): ").strip()
        try:
            key = int(value)
        except ValueError:
            key = None
        if key is not None and KEY_MIN <= key <= KEY_MAX:
            return key
        print(f"  Eroare: cheia trebuie să fie un număr întreg între {KEY_MIN} și {KEY_MAX} inclusiv.")


def read_text(prompt):
    while True:
        text, bad = normalize(input(prompt))
        if bad is not None:
            print(f"  Eroare: caracterul '{bad}' nu este permis. Sunt permise doar literele "
                  "alfabetului român (A-Z, Ă, Â, Î, Ș, Ț, majuscule sau minuscule) și spațiul.")
        elif not text:
            print("  Eroare: textul nu poate fi gol.")
        else:
            return text


def read_keyword():
    while True:
        keyword, bad = normalize(input(f"Introduceți cheia k2 (cuvânt cheie, minim {KEYWORD_MIN_LEN} litere): "))
        if bad is not None:
            print(f"  Eroare: caracterul '{bad}' nu este permis în cuvântul cheie. Sunt permise doar "
                  "literele alfabetului român (A-Z, Ă, Â, Î, Ș, Ț).")
        elif len(keyword) < KEYWORD_MIN_LEN:
            print(f"  Eroare: cuvântul cheie trebuie să conțină cel puțin {KEYWORD_MIN_LEN} litere "
                  f"(ați introdus {len(keyword)}).")
        else:
            return keyword


def run_task(two_keys):
    op = read_choice("Operația: 1 - criptare, 2 - decriptare: ", ["1", "2"])
    k1 = read_key()
    alphabet = ALPHABET
    if two_keys:
        k2 = read_keyword()
        alphabet = build_permuted_alphabet(k2)
        #afisez alfabetul ca sa se poata verifica de mana
        print("Alfabetul inițial:  " + " ".join(ALPHABET))
        print("Alfabetul permutat: " + " ".join(alphabet))

    if op == "1":
        message = read_text("Introduceți mesajul: ")
        print(f"Mesajul prelucrat: {message}")
        print(f"Criptograma:       {encrypt(message, k1, alphabet)}")
    else:
        cipher = read_text("Introduceți criptograma: ")
        print(f"Criptograma:       {cipher}")
        print(f"Mesajul decriptat: {decrypt(cipher, k1, alphabet)}")


def main():
    #altfel consola din windows nu afiseaza bine diacriticele
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    while True:
        print("\n=== Cifrul Cezar (alfabetul român, n = 31) ===")
        print("1 - Sarcina 1.1: cifrul Cezar cu o cheie")
        print("2 - Sarcina 1.2: cifrul Cezar cu două chei (permutare)")
        print("0 - Ieșire")
        choice = read_choice("Alegeți: ", ["0", "1", "2"])
        if choice == "0":
            break
        run_task(two_keys=(choice == "2"))


if __name__ == "__main__":
    main()
