"""Base58Check und Bech32 (BIP173) – stdlib only."""

from __future__ import annotations

import hashlib

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _double_sha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


# ---------------------------------------------------------------- Base58Check

def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, rem = divmod(n, 58)
        out = B58_ALPHABET[rem] + out
    for byte in data:  # führende Null-Bytes -> '1'
        if byte == 0:
            out = "1" + out
        else:
            break
    return out or "1"


def base58_decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58_ALPHABET.index(ch)
    body = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def base58check_encode(payload: bytes, version: int) -> str:
    data = bytes([version]) + payload
    checksum = _double_sha256(data)[:4]
    return base58_encode(data + checksum)


def base58check_decode(s: str):
    """-> (version_byte, payload). Wirft ValueError bei falscher Checksumme."""
    raw = base58_decode(s)
    if len(raw) < 5:
        raise ValueError("Base58Check zu kurz")
    data, checksum = raw[:-4], raw[-4:]
    if _double_sha256(data)[:4] != checksum:
        raise ValueError("Base58Check-Checksumme falsch")
    return data[0], data[1:]


# ---------------------------------------------------------------- Bech32

def _bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frm, to, pad=True):
    acc = bit = 0
    ret = []
    maxv = (1 << to) - 1
    for value in data:
        acc = (acc << frm) | value
        bit += frm
        while bit >= to:
            bit -= to
            ret.append((acc >> bit) & maxv)
    if pad and bit:
        ret.append((acc << (to - bit)) & maxv)
    return ret


def bech32_encode(hrp: str, witver: int, prog: bytes) -> str:
    data = [witver] + _convertbits(list(prog), 8, 5)
    values = _hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def bech32_decode(s: str):
    """-> (hrp, witver, prog_bytes)."""
    pos = s.rfind("1")
    if pos < 1 or len(s) > 90:
        raise ValueError("Bech32: kein Trenner")
    hrp, data_part = s[:pos].lower(), s[pos + 1 :].lower()
    data = [BECH32_CHARSET.index(c) for c in data_part]
    if _bech32_polymod(_hrp_expand(hrp) + data) != 1:
        raise ValueError("Bech32-Checksumme falsch")
    data = data[:-6]
    witver = data[0]
    prog = _convertbits(data[1:], 5, 8, pad=False)
    if len(prog) < 2 or len(prog) > 40:
        raise ValueError("Bech32: witprog-Länge ungültig")
    # Padding-Check: die verworfenen Rest-Bits (nach den vollen Bytes) müssen 0 sein
    acc = bit = 0
    for v in data[1:]:
        acc = (acc << 5) | v
        bit += 5
        while bit >= 8:
            bit -= 8
            acc &= (1 << bit) - 1
    if acc:
        raise ValueError("Bech32: Padding ungültig")
    return hrp, witver, bytes(prog)


def p2wpkh_address(hash160: bytes, hrp: str = "bc") -> str:
    """P2WPKH-Adresse aus HASH160 des Pubkeys."""
    assert len(hash160) == 20
    return bech32_encode(hrp, 0, hash160)


def p2wpkh_script(hash160: bytes) -> bytes:
    return b"\x00\x14" + hash160


def address_to_script(addr: str):
    """P2WPKH-Adresse -> (hrp, scriptPubKey)."""
    hrp, witver, prog = bech32_decode(addr)
    if witver != 0 or len(prog) != 20:
        raise ValueError(f"kein P2WPKH: {addr}")
    return hrp, p2wpkh_script(prog)


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest() \
        if _has_ripemd160() else _ripemd160_fallback(hashlib.sha256(data).digest())


def _has_ripemd160():
    try:
        hashlib.new("ripemd160")
        return True
    except ValueError:
        return False


def _ripemd160_fallback(data: bytes) -> bytes:
    """Reines-Python-RIPEMD160 (für Windows/OpenSSL 3, das kein ripemd160 mitbringt)."""
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    # Tabellen aus OpenSSL rmdconst.h (WL/SL links, WR/SR rechts)
    RL_ = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
           7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
           3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
           1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
           4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    RR_ = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
           6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
           15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
           8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
           12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
          7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
          11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
          9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
          15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]

    def rol(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def f(j, x, y, z):
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | (~x & z)
        if j < 48:
            return (x | ~y) ^ z
        if j < 64:
            return (x & z) | (y & ~z)
        return x ^ (y | ~z)

    msg = bytearray(data)
    length = len(data) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += length.to_bytes(8, "little")

    for off in range(0, len(msg), 64):
        X = [int.from_bytes(msg[off + i * 4 : off + i * 4 + 4], "little") for i in range(16)]
        a, b, c, d, e = h
        aa, bb, cc, dd, ee = h
        for j in range(80):
            rnd = j // 16
            t = rol((a + f(j, b, c, d) + X[RL_[j]] + KL[rnd]) & 0xFFFFFFFF, SL[j]) + e
            t &= 0xFFFFFFFF
            a, e, d, c, b = e, d, rol(c, 10), b, t
            # rechte Linie: umgekehrte Rundfunktion (f5,f4,f3,f2,f1)
            t = rol((aa + f((4 - rnd) * 16, bb, cc, dd) + X[RR_[j]] + KR[rnd]) & 0xFFFFFFFF, SR[j]) + ee
            t &= 0xFFFFFFFF
            aa, ee, dd, cc, bb = ee, dd, rol(cc, 10), bb, t
        t = (h[1] + c + dd) & 0xFFFFFFFF
        h = [t,
             (h[2] + d + ee) & 0xFFFFFFFF,
             (h[3] + e + aa) & 0xFFFFFFFF,
             (h[4] + a + bb) & 0xFFFFFFFF,
             (h[0] + b + cc) & 0xFFFFFFFF]
    return b"".join(v.to_bytes(4, "little") for v in h)