# Lab 6 - Hash functions and digital signatures
#   Task 2: RSA signature,     n >= 3072 bits, hash function MD5
#   Task 3: ElGamal signature, given p and g = 2, hash function MD4
# The message m is the plaintext obtained in Lab 2 (file message.txt).
#
# Run:  python signatures.py          -> new random keys, prints every step
#       python signatures.py --save   -> also saves output.txt and lab6_wolfram.wl

import hashlib
import secrets
import sys
from math import gcd

from md4 import md4

P = int(
    "323170060713110073001535134778251633624880571334890751745884"
    "34139269806834136210002792056362640164685458556357935330816928"
    "82902308057347262527355474246124574102620252791657297286270630"
    "03252634282131457669314142236542209411113486299916574782680342"
    "30553086349050635557712219187890332729569696129743856241741236"
    "23722519734640269185579776797682301462539793305801522685873076"
    "11975324364674758554607150438968449403661304976978128542959586"
    "59597567051283852132784468522925504568272879113720098931873959"
    "14337417583782600027803497319855206060753323412260325468408812"
    "0031105907484281003994966956119696956248629032338072839127039"
)
G = 2

lines = []


def out(text=""):
    print(text)
    lines.append(text)


def is_prime(n, rounds=40):
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_prime(candidate):
            return candidate


def random_between(low, high):
    return low + secrets.randbelow(high - low + 1)


def tampered(message):
    """A copy of the message with one letter changed (to show that verification fails)."""
    return message.replace(b"4,000", b"5,000", 1)


# ---------- Task 2: RSA signature with MD5 ----------

def rsa_signature(message):
    out("=" * 70)
    out("TASK 2 - RSA digital signature, hash function MD5")
    out("=" * 70)
    h_hex = hashlib.md5(message).hexdigest()
    h = int(h_hex, 16)
    out("Step 1. Hash of the message: h = MD5(m)")
    out(f"MD5 (hex)     = {h_hex}")
    out(f"MD5 (decimal) = {h}")

    out("Step 2. Key generation: two random primes p, q of 1536 bits")
    p = random_prime(1536)
    q = random_prime(1536)
    out(f"p = {p}")
    out(f"q = {q}")
    n = p * q
    phi = (p - 1) * (q - 1)
    out(f"n = p * q = {n}")
    out(f"BitLength(n) = {n.bit_length()} bits  (requirement: at least 3072)")
    out(f"phi = (p - 1)(q - 1) = {phi}")
    e = 65537
    d = pow(e, -1, phi)
    out(f"e = {e},  gcd(e, phi) = {gcd(e, phi)}")
    out(f"d = e^(-1) mod phi = {d}")
    out("Public key (e, n), private key (d, n)")

    s = pow(h, d, n)
    out("Step 3. Signing (with the PRIVATE key): s = h^d mod n")
    out(f"s = {s}")

    out("Step 4. Verification (with the PUBLIC key): h' = s^e mod n, compare with MD5(m)")
    h_check = pow(s, e, n)
    out(f"h' = s^e mod n = {h_check}")
    out(f"MD5(m)         = {int(hashlib.md5(message).hexdigest(), 16)}")
    out(f"Signature VALID: {h_check == int(hashlib.md5(message).hexdigest(), 16)}")

    fake = tampered(message)
    h_fake = int(hashlib.md5(fake).hexdigest(), 16)
    out("Step 5. Test: the message is modified ('4,000' -> '5,000'), the signature is kept")
    out(f"MD5(modified m) = {h_fake}")
    out(f"Signature VALID: {pow(s, e, n) == h_fake}")
    return {"p": p, "q": q, "e": e, "h": h}


# ---------- Task 3: ElGamal signature with MD4 ----------

def elgamal_signature(message):
    out("=" * 70)
    out("TASK 3 - ElGamal digital signature, hash function MD4")
    out("=" * 70)
    out(f"Given: p ({P.bit_length()} bits, prime: {is_prime(P)}), generator g = {G}")
    h_hex = md4(message).hex()
    h = int(h_hex, 16)
    out("Step 1. Hash of the message: h = MD4(m)")
    out(f"MD4 (hex)     = {h_hex}")
    out(f"MD4 (decimal) = {h}")

    x = random_between(2, P - 2)
    y = pow(G, x, P)
    out("Step 2. Private key x (1 < x < p - 1), public key y = g^x mod p")
    out(f"x = {x}")
    out(f"y = {y}")

    while True:
        k = random_between(2, P - 2)
        if gcd(k, P - 1) != 1:
            continue
        r = pow(G, k, P)
        k_inv = pow(k, -1, P - 1)
        s = ((h - x * r) * k_inv) % (P - 1)
        if s != 0:
            break
    out("Step 3. Signing: random k with gcd(k, p - 1) = 1")
    out(f"k = {k}")
    out(f"gcd(k, p - 1) = {gcd(k, P - 1)}")
    out("r = g^k mod p")
    out(f"r = {r}")
    out("k^(-1) mod (p - 1)")
    out(f"k_inv = {k_inv}")
    out("s = (h - x * r) * k^(-1) mod (p - 1)")
    out(f"s = {s}")
    out("Signature = (r, s)")

    out("Step 4. Verification: check 0 < r < p and g^h = y^r * r^s (mod p)")
    left = pow(G, h, P)
    right = (pow(y, r, P) * pow(r, s, P)) % P
    out(f"g^h mod p         = {left}")
    out(f"y^r * r^s mod p   = {right}")
    out(f"Signature VALID: {0 < r < P and left == right}")

    fake = tampered(message)
    h_fake = int(md4(fake).hex(), 16)
    out("Step 5. Test: the message is modified ('4,000' -> '5,000'), the signature is kept")
    out(f"MD4(modified m) = {h_fake}")
    out(f"Signature VALID: {pow(G, h_fake, P) == right}")
    return {"x": x, "k": k, "h": h}


def wolfram_string(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_wolfram(message, rsa_vals, elg_vals):
    text = f'''(* Lab 6 - Hash functions and digital signatures - Wolfram Mathematica / Wolfram Cloud *)
(* The random values below are the ones used in the report.                        *)
(* To generate new ones, use the commented RandomPrime / RandomInteger lines.       *)

(* ===== The message m obtained in Lab 2 ===== *)
msg = {wolfram_string(message.decode("utf-8"))};
bytes = StringToByteArray[msg, "UTF-8"];
Length[bytes]

(* ===== Task 2: RSA signature with MD5 ===== *)
h = Hash[bytes, "MD5"]
Hash[bytes, "MD5", "HexString"]
h == {rsa_vals["h"]}   (* must be True: same hash as in the report *)
(* p = RandomPrime[{{3*2^1534, 2^1536 - 1}}]; q = RandomPrime[{{3*2^1534, 2^1536 - 1}}]; *)
p = {rsa_vals["p"]};
q = {rsa_vals["q"]};
{{PrimeQ[p], PrimeQ[q]}}
n = p*q
BitLength[n]
phi = (p - 1)*(q - 1)
e = {rsa_vals["e"]};
GCD[e, phi]
d = PowerMod[e, -1, phi]
s = PowerMod[h, d, n]            (* signature *)
PowerMod[s, e, n] == h           (* verification *)

(* ===== Task 3: ElGamal signature with MD4 ===== *)
pp = {P};
g = {G};
h4 = Hash[bytes, "MD4"]
Hash[bytes, "MD4", "HexString"]
h4 == {elg_vals["h"]}   (* must be True *)
(* x = RandomInteger[{{2, pp - 2}}]; *)
x = {elg_vals["x"]};
y = PowerMod[g, x, pp]
(* k = RandomInteger[{{2, pp - 2}}] with GCD[k, pp - 1] == 1 *)
k = {elg_vals["k"]};
GCD[k, pp - 1]
r = PowerMod[g, k, pp]
kInv = PowerMod[k, -1, pp - 1]
s2 = Mod[(h4 - x*r)*kInv, pp - 1]
(* verification *)
PowerMod[g, h4, pp]
Mod[PowerMod[y, r, pp]*PowerMod[r, s2, pp], pp]
PowerMod[g, h4, pp] == Mod[PowerMod[y, r, pp]*PowerMod[r, s2, pp], pp]
'''
    with open("lab6_wolfram.wl", "w", encoding="utf-8") as f:
        f.write(text)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    with open("message.txt", "rb") as f:
        message = f.read()
    out("Message m (plaintext from Lab 2, file message.txt):")
    out(f"  length: {len(message)} bytes (UTF-8)")
    out(f"  begins: {message[:70].decode()}...")
    rsa_vals = rsa_signature(message)
    elg_vals = elgamal_signature(message)
    if "--save" in sys.argv:
        with open("output.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        write_wolfram(message, rsa_vals, elg_vals)
        print("\nSaved output.txt and lab6_wolfram.wl")


if __name__ == "__main__":
    main()
