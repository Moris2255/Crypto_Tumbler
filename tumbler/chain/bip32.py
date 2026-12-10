"""BIP32 HD-Wallet-Ableitung (nur Privatzweig, P2WPKH).

Unterstützt:
- Seed (BIP39-Mnemonic oder rohe Bytes) -> Master-Key
- xprv -> Kind-Schlüssel entlang Pfaden wie m/84'/0'/0'
- Adressableitung: external chain 0/i und internal/change chain 1/i

Stdlib only. Testvektoren: BIP32-Spezifikation (Testvektor 1).
"""

from __future__ import annotations

import hashlib
import hmac
import struct

from .encoding import base58check_encode, p2wpkh_address
from .secp256k1 import N, compress, point_mul

HARDENED = 0x80000000


class HDKey:
    __slots__ = ("privkey", "chain_code", "depth", "fingerprint", "index")

    def __init__(self, privkey: int, chain_code: bytes, depth: int = 0,
                 fingerprint: bytes = b"\x00\x00\x00\x00", index: int = 0):
        self.privkey = privkey
        self.chain_code = chain_code
        self.depth = depth
        self.fingerprint = fingerprint
        self.index = index

    # ------------------------------------------------------------ Ableitung

    def ckd_priv(self, index: int) -> "HDKey":
        if index >= HARDENED:
            data = b"\x00" + self.privkey.to_bytes(32, "big") + struct.pack(">I", index)
        else:
            data = compress(point_mul(self.privkey)) + struct.pack(">I", index)
        i = hmac.new(self.chain_code, data, hashlib.sha512).digest()
        il, ir = i[:32], i[32:]
        child = (int.from_bytes(il, "big") + self.privkey) % N
        if child == 0:
            raise ValueError("CKDpriv: Kind-Schlüssel ist Null (extrem selten)")
        return HDKey(child, ir, self.depth + 1, self.identifier()[:4], index)

    def identifier(self) -> bytes:
        """HASH160 des komprimierten Pubkeys."""
        from .encoding import hash160

        return hash160(compress(point_mul(self.privkey)))

    # ------------------------------------------------------------ Serialisierung

    def to_xprv(self, version: int = 0x0488ADE4) -> str:
        # xprv-Rohdaten (78 Bytes): version(4) + depth(1) + fp(4) + index(4)
        #   + chain_code(32) + 0x00 + privkey(32).
        # base58check_encode setzt das erste Versionsbyte (0x04) selbst dazu,
        # also beginnt der Payload mit den restlichen 3 Versionsbytes.
        payload = (
            struct.pack(">I", version)[1:]
            + bytes([self.depth])
            + self.fingerprint
            + struct.pack(">I", self.index)
            + self.chain_code
            + b"\x00"
            + self.privkey.to_bytes(32, "big")
        )  # 77 Bytes
        return base58check_encode(payload, version >> 24)

    @classmethod
    def from_xprv(cls, xprv: str, version: int = 0x0488ADE4) -> "HDKey":
        from .encoding import base58check_decode

        ver, payload = base58check_decode(xprv)
        if ver != (version >> 24) or len(payload) != 77:
            raise ValueError("keine gültige xprv")
        # payload[0:3] = Versionsbytes 2-4, dann Standard-Layout
        depth = payload[3]
        fingerprint = payload[4:8]
        index = struct.unpack(">I", payload[8:12])[0]
        chain_code = payload[12:44]
        privkey = int.from_bytes(payload[45:], "big")  # payload[44] = 0x00
        return cls(privkey, chain_code, depth, fingerprint, index)


def parse_path(path: str):
    """'m/84'/0'/0'/0/5' -> [84|0x80000000, 0, ...]"""
    parts = path.replace("h", "'").replace("H", "'").split("/")
    if parts[0] == "m":
        parts = parts[1:]
    out = []
    for p in parts:
        hardened = p.endswith("'")
        idx = int(p[:-1] if hardened else p)
        out.append(idx + HARDENED if hardened else idx)
    return out


def derive_path(master: HDKey, path: str) -> HDKey:
    key = master
    for index in parse_path(path):
        key = key.ckd_priv(index)
    return key


def seed_from_mnemonic(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP39: Mnemonic -> 64-Byte-Seed (PBKDF2-HMAC-SHA512)."""
    normalized = " ".join(mnemonic.split())
    salt = "mnemonic" + passphrase
    return hashlib.pbkdf2_hmac("sha512", normalized.encode(), salt.encode(), 2048, dklen=64)


def master_from_seed(seed: bytes) -> HDKey:
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return HDKey(int.from_bytes(i[:32], "big"), i[32:])


class KeyChain:
    """Leitet Adressen + private Schlüssel für ein BIP44/49/84-Pfad-Ableitung ab.

    usage = KeyChain(master, account_path="m/84'/0'/0'", hrp="bc")
    key_chain.next_external() -> (adresse, privkey_int)
    """

    def __init__(self, master: HDKey, account_path: str = "m/84'/0'/0'", hrp: str = "bc"):
        self.master = master
        self.account_path = account_path
        self.hrp = hrp
        self._account = derive_path(master, account_path)
        self._ext_index = 0
        self._int_index = 0

    def _address_for(self, key: HDKey) -> str:
        return p2wpkh_address(key.identifier(), self.hrp)

    def next_external(self):
        """Neue Empfangs-Adresse (chain 0)."""
        key = self._account.ckd_priv(0).ckd_priv(self._ext_index)
        self._ext_index += 1
        return self._address_for(key), key.privkey

    def next_internal(self):
        """Neue Change-/Auszahl-Adresse (chain 1)."""
        key = self._account.ckd_priv(1).ckd_priv(self._int_index)
        self._int_index += 1
        return self._address_for(key), key.privkey

    def peek_external(self, index: int):
        key = self._account.ckd_priv(0).ckd_priv(index)
        return self._address_for(key), key.privkey

    def peek_internal(self, index: int):
        key = self._account.ckd_priv(1).ckd_priv(index)
        return self._address_for(key), key.privkey