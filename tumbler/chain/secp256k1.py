"""Minimale secp256k1-Mathematik (stdlib only).

Nötig für: BIP32-Ableitung, ECDSA-Signaturen (DER) für P2WPKH-Inputs.
Deterministische Nonces via RFC 6979 (HMAC-SHA256), damit Signaturen reproduzierbar sind.
"""

from __future__ import annotations

import hashlib
import hmac

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (Gx, Gy)


def inv(a: int, m: int = P) -> int:
    return pow(a, m - 2, m)


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = 3 * x1 * x1 * inv(2 * y1 % P) % P
    else:
        lam = (y2 - y1) * inv((x2 - x1) % P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k: int, point=G):
    k %= N
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def pubkey_point(privkey: int):
    return point_mul(privkey)


def compress(pub) -> bytes:
    x, y = pub
    prefix = b"\x02" if y % 2 == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def decompress(data: bytes):
    prefix, x = data[0], int.from_bytes(data[1:], "big")
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if (y * y) % P != y2:
        raise ValueError("ungültiger komprimierter Punkt")
    if (y % 2 == 0) != (prefix == 2):
        y = P - y
    return (x, y)


# ---------------------------------------------------------------- RFC 6979

def _rfc6979_k(privkey: int, msg_hash: bytes) -> int:
    """Deterministisches k nach RFC 6979 (HMAC-SHA256)."""
    h1 = msg_hash
    v = b"\x01" * 32
    m = b"\x00" * 32
    ikm = privkey.to_bytes(32, "big") + h1
    m = hmac.new(ikm, v + b"\x00", hashlib.sha256).digest()
    v = hmac.new(ikm, v, hashlib.sha256).digest()
    m = hmac.new(ikm, v + b"\x01", hashlib.sha256).digest()
    v = hmac.new(ikm, v, hashlib.sha256).digest()
    while True:
        t = b""
        while len(t) < 32:
            v = hmac.new(ikm, v, hashlib.sha256).digest()
            t += v
        k = int.from_bytes(t[:32], "big")
        if 1 <= k < N:
            return k
        v = hmac.new(ikm, v + b"\x00", hashlib.sha256).digest()


def sign(privkey: int, msg_hash: bytes) -> bytes:
    """ECDSA-Signatur (DER, low-S) über 32-Byte-Hash."""
    z = int.from_bytes(msg_hash, "big")
    while True:
        k = _rfc6979_k(privkey, msg_hash)
        R = point_mul(k)
        r = R[0] % N
        if r == 0:
            continue
        s = (inv(k, N) * (z + r * privkey)) % N
        if s == 0:
            continue
        # low-S normalisieren (BIP62/Bitcoin-Standard)
        if s > N // 2:
            s = N - s
        return _der_encode(r, s)


def sign_with_recovery(privkey: int, msg_hash: bytes):
    """Wie sign(), gibt zusätzlich (r, s, recovery_id) zurück."""
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_k(privkey, msg_hash)
    R = point_mul(k)
    r = R[0] % N
    s = (inv(k, N) * (z + r * privkey)) % N
    recovery = (R[1] & 1) | (0 if r == R[0] else 2)
    if s > N // 2:
        s = N - s
        recovery ^= 1
    return _der_encode(r, s), r, s, recovery


def _der_encode(r: int, s: int) -> bytes:
    def der_int(v: int) -> bytes:
        b = v.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    ri, si = der_int(r), der_int(s)
    body = ri + si
    return b"\x30" + bytes([len(body)]) + body


def verify(pubkey_compressed: bytes, msg_hash: bytes, sig_der: bytes) -> bool:
    """ECDSA-Verify (DER)."""
    try:
        pub = decompress(pubkey_compressed)
        # DER parsen
        assert sig_der[0] == 0x30
        total = sig_der[1]
        seq = sig_der[2 : 2 + total]
        assert seq[0] == 0x02
        rl = seq[1]
        r = int.from_bytes(seq[2 : 2 + rl], "big")
        off = 2 + rl
        assert seq[off] == 0x02
        sl = seq[off + 1]
        s = int.from_bytes(seq[off + 2 : off + 2 + sl], "big")
        if not (1 <= r < N and 1 <= s < N):
            return False
        z = int.from_bytes(msg_hash, "big")
        w = inv(s, N)
        u1 = z * w % N
        u2 = r * w % N
        point = point_add(point_mul(u1, G), point_mul(u2, pub))
        if point is None:
            return False
        return point[0] % N == r
    except (AssertionError, IndexError, ValueError):
        return False


def privkey_to_wif(privkey: int, compressed: bool = True) -> str:
    """WIF-Kodierung (Base58Check), für Export/Debug."""
    from .encoding import base58check_encode

    payload = privkey.to_bytes(32, "big") + (b"\x01" if compressed else b"")
    return base58check_encode(payload, 0x80)


def wif_to_privkey(wif: str) -> int:
    from .encoding import base58check_decode

    version, payload = base58check_decode(wif)
    if version != 0x80 or len(payload) not in (32, 33):
        raise ValueError("keine gültige WIF (mainnet, komprimiert oder nicht)")
    return int.from_bytes(payload[:32], "big")