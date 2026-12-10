"""Bitcoin-Transaktionen (P2WPKH): Serialisierung, BIP143-Sighash, Signierung.

Wird von der Engine gebraucht, um Mix-Txs zu bauen – im Sim-Backend nur für
Txids/Validierung, im Electrum-Backend echt signiert und gebroadcastet.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from .encoding import address_to_script, hash160
from .secp256k1 import compress, point_mul


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _serpoint(pubkey_compressed: bytes) -> bytes:
    return bytes([len(pubkey_compressed)]) + pubkey_compressed


@dataclass
class TxInput:
    prev_txid: bytes      # 32 Byte, interne Order (wie in Electrum: reversed hex)
    prev_vout: int
    signature: bytes = b""       # DER-Signatur (ohne SIGHASH-Byte)
    pubkey: bytes = b""          # komprimierter Pubkey
    sequence: int = 0xFFFFFFFD   # RBF-fähig, aber < 0xFFFFFFFF (locktime nutzen)


@dataclass
class TxOutput:
    value_sat: int
    script_pubkey: bytes


@dataclass
class Transaction:
    inputs: list[TxInput] = field(default_factory=list)
    outputs: list[TxOutput] = field(default_factory=list)
    locktime: int = 0
    version: int = 2

    # ------------------------------------------------------------ Serialisierung

    def serialize_no_witness(self) -> bytes:
        out = struct.pack("<i", self.version) + _varint(len(self.inputs))
        for inp in self.inputs:
            out += inp.prev_txid + struct.pack("<I", inp.prev_vout) + _varint(0) + struct.pack("<I", inp.sequence)
        out += _varint(len(self.outputs))
        for o in self.outputs:
            out += struct.pack("<q", o.value_sat) + _varint(len(o.script_pubkey)) + o.script_pubkey
        out += struct.pack("<I", self.locktime)
        return out

    def serialize_witness(self) -> bytes:
        """Komplette Tx inkl. Witness (für Broadcast)."""
        base = self.serialize_no_witness()
        if not any(i.signature for i in self.inputs):
            return base
        out = struct.pack("<i", self.version) + b"\x00\x01" + _varint(len(self.inputs))
        for inp in self.inputs:
            out += inp.prev_txid + struct.pack("<I", inp.prev_vout) + _varint(0) + struct.pack("<I", inp.sequence)
        out += _varint(len(self.outputs))
        for o in self.outputs:
            out += struct.pack("<q", o.value_sat) + _varint(len(o.script_pubkey)) + o.script_pubkey
        for inp in self.inputs:
            if inp.signature:
                out += _varint(2) + _serpoint(inp.pubkey) + bytes([len(inp.signature)]) + inp.signature
            else:
                out += b"\x00"
        out += struct.pack("<I", self.locktime)
        return out

    def txid(self) -> str:
        """Txid als Hex (interne Order, little-endian wie Electrum sie liefert)."""
        d = hashlib.sha256(hashlib.sha256(self.serialize_no_witness()).digest()).digest()
        return d[::-1].hex()

    def wtxid(self) -> str:
        d = hashlib.sha256(hashlib.sha256(self.serialize_witness()).digest()).digest()
        return d[::-1].hex()


# ---------------------------------------------------------------- BIP143 Sighash

def bip143_sighash(tx: Transaction, in_index: int, script_pubkey: bytes,
                   value_sat: int) -> bytes:
    """BIP143-Hash für P2WPKH-Eingänge (SIGHASH_ALL)."""
    hash_prevouts = hashlib.sha256(b"".join(
        i.prev_txid + struct.pack("<I", i.prev_vout) for i in tx.inputs)).digest()
    hash_sequence = hashlib.sha256(b"".join(
        struct.pack("<I", i.sequence) for i in tx.inputs)).digest()
    hash_outputs = hashlib.sha256(b"".join(
        struct.pack("<q", o.value_sat) + _varint(len(o.script_pubkey)) + o.script_pubkey
        for o in tx.outputs)).digest()

    inp = tx.inputs[in_index]
    script_code = b"\x19\x76\xa9\x14" + hash160(inp.pubkey) + b"\x88\xac"

    preimage = (
        struct.pack("<i", tx.version)
        + hash_prevouts
        + hash_sequence
        + inp.prev_txid
        + struct.pack("<I", inp.prev_vout)
        + _varint(len(script_code))
        + script_code
        + struct.pack("<q", value_sat)
        + struct.pack("<I", inp.sequence)
        + hash_outputs
        + struct.pack("<I", tx.locktime)
        + struct.pack("<I", 1)  # SIGHASH_ALL
    )
    return hashlib.sha256(preimage).digest()


def sign_input(tx: Transaction, in_index: int, script_pubkey: bytes,
               value_sat: int, privkey: int) -> None:
    """Signiert einen P2WPKH-Input und setzt pubkey/signature am TxInput."""
    from .secp256k1 import sign

    pub = compress(point_mul(privkey))
    tx.inputs[in_index].pubkey = pub
    # temporär leeren Sig-Platzhalter für Serialisierung (Sig wird ins Preimage nicht mit serialisiert)
    sighash = bip143_sighash(tx, in_index, script_pubkey, value_sat)
    tx.inputs[in_index].signature = sign(privkey, sighash)


def estimate_vsize(n_in: int, n_out: int) -> int:
    """Vsize-Schätzung für P2WPKH-Tx (1 Input ~68 vB, 1 Output ~31 vB, Base ~10.5 vB)."""
    base = 10.5 + n_in * 67.75 + n_out * 31.0
    return int(base) + 1


def txid_hex_to_internal(hex_txid: str) -> bytes:
    """Electrum/Lese-Order-Hex -> interne Byte-Reihenfolge."""
    return bytes.fromhex(hex_txid)[::-1]


def internal_to_txid_hex(internal: bytes) -> str:
    return internal[::-1].hex()