# MD4 hash function (RFC 1320).
# Python's hashlib does not offer MD4 anymore (OpenSSL 3 removed it), so it is written here.

import struct

MASK = 0xFFFFFFFF


def _rotl(value, shift):
    value &= MASK
    return ((value << shift) | (value >> (32 - shift))) & MASK


def md4(data: bytes) -> bytes:
    F = lambda x, y, z: (x & y) | (~x & z)
    G = lambda x, y, z: (x & y) | (x & z) | (y & z)
    H = lambda x, y, z: x ^ y ^ z

    # padding: 1 bit, zeros, then the length in bits (64-bit little endian)
    msg = bytearray(data)
    bit_length = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_length)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for offset in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[offset:offset + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in (0, 4, 8, 12):                         # round 1
            a = _rotl(a + F(b, c, d) + X[i], 3)
            d = _rotl(d + F(a, b, c) + X[i + 1], 7)
            c = _rotl(c + F(d, a, b) + X[i + 2], 11)
            b = _rotl(b + F(c, d, a) + X[i + 3], 19)
        for i in (0, 1, 2, 3):                          # round 2
            a = _rotl(a + G(b, c, d) + X[i] + 0x5A827999, 3)
            d = _rotl(d + G(a, b, c) + X[i + 4] + 0x5A827999, 5)
            c = _rotl(c + G(d, a, b) + X[i + 8] + 0x5A827999, 9)
            b = _rotl(b + G(c, d, a) + X[i + 12] + 0x5A827999, 13)
        for i in (0, 2, 1, 3):                          # round 3
            a = _rotl(a + H(b, c, d) + X[i] + 0x6ED9EBA1, 3)
            d = _rotl(d + H(a, b, c) + X[i + 8] + 0x6ED9EBA1, 9)
            c = _rotl(c + H(d, a, b) + X[i + 4] + 0x6ED9EBA1, 11)
            b = _rotl(b + H(c, d, a) + X[i + 12] + 0x6ED9EBA1, 15)
        a, b, c, d = (a + aa) & MASK, (b + bb) & MASK, (c + cc) & MASK, (d + dd) & MASK
    return struct.pack("<4I", a, b, c, d)


if __name__ == "__main__":
    # test vectors from RFC 1320
    tests = {
        b"": "31d6cfe0d16ae931b73c59d7e0c089c0",
        b"a": "bde52cb31de33e46245e05fbdbd6fb24",
        b"abc": "a448017aaf21d8525fc10ae87aa6729d",
        b"message digest": "d9130a8164549fe818874806e1c7014b",
        b"12345678901234567890" * 4: "e33b4ddc9c38f2199c3e7b164fcc0536",
    }
    for data, expected in tests.items():
        assert md4(data).hex() == expected, data
    print("MD4 test vectors OK")
