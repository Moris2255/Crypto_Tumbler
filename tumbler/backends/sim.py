"""Simulierte Bitcoin-Chain – alles offline, ohne Dependencies.

- Faucet-Finanzierung: eine faucet-Utxo (Genesis) versorgt Adressen mit Coins.
- UTXO-Pool in RAM; broadcast() validiert Inputs + BIP143-Signaturen,
  verbucht Outputs und liefert die txid zurück.
- mine(n) erhöht die Höhe -> mehr Bestätigungen.

Deterministisch: gleicher Seed -> gleiche Faucet-Adressen.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from ..chain.bip32 import KeyChain, master_from_seed
from ..chain.encoding import bech32_encode, p2wpkh_script
from ..chain.secp256k1 import verify
from ..chain.tx import (Transaction, TxInput, TxOutput, bip143_sighash,
                        internal_to_txid_hex, sign_input, txid_hex_to_internal)
from .base import ChainBackend, Utxo

FAUCET_GENESIS_VALUE = 50 * 100_000_000  # 50 BTC


class SimChain(ChainBackend):
    name = "sim"

    def __init__(self, seed: bytes | None = None, start_height: int = 100_000,
                 fee_rate_sat_vb: int = 1, hrp: str = "bc", state_path=None):
        self._height = start_height
        self._fee_rate = fee_rate_sat_vb
        self._hrp = hrp
        # outpoint-String ("txid:vout") -> Record des ungespendeten Outputs
        self._utxos: dict[str, dict] = {}
        # Tx-Historie: txid_hex -> [(vout, value_sat)] (bleibt auch nach Spend erhalten)
        self._txs: dict[str, list[tuple[int, int]]] = {}
        # Faucet-Wallet (deterministisch aus seed)
        if seed is None:
            seed = hashlib.sha256(b"tumbler-sim-default-seed").digest()
        master = master_from_seed(seed)
        self._faucet_keys = KeyChain(master, "m/84'/0'/0'", hrp=hrp)
        addr, priv = self._faucet_keys.peek_external(0)
        self._faucet_priv: dict[str, int] = {addr: priv}

        # Persistenz: state_path (JSON) -> Chain überlebt Prozess-Neustarts.
        # Sonst Genesis-Utxo für die Faucet-Adresse anlegen (kein echter Tx nötig).
        self._state_path = Path(state_path) if state_path else None
        if not self._load_state():
            genesis_txid = hashlib.sha256(b"sim-faucet-genesis").hexdigest()
            self._utxos[f"{genesis_txid}:0"] = {
                "value_sat": FAUCET_GENESIS_VALUE,
                "script": p2wpkh_script(_h160(addr)),
                "address": addr,
                "height": 1,
            }

    # ------------------------------------------------------------ Persistenz

    def _load_state(self) -> bool:
        if not self._state_path or not self._state_path.exists():
            return False
        import json as _json
        data = _json.loads(self._state_path.read_text(encoding="utf-8"))
        self._height = data["height"]
        self._utxos = {k: {"value_sat": r["value_sat"], "script": bytes.fromhex(r["script"]),
                           "address": r["address"], "height": r["height"]}
                       for k, r in data["utxos"].items()}
        self._txs = {t: [(v, val) for v, val in outs] for t, outs in data["txs"].items()}
        return True

    def _save_state(self) -> None:
        if not self._state_path:
            return
        import json as _json
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "height": self._height,
            "utxos": {k: {"value_sat": r["value_sat"], "script": r["script"].hex(),
                          "address": r["address"], "height": r["height"]}
                      for k, r in self._utxos.items()},
            "txs": {t: [[v, val] for v, val in outs] for t, outs in self._txs.items()},
        }
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(_json.dumps(payload), encoding="utf-8")
        tmp.replace(self._state_path)

    # ------------------------------------------------------------ Chain-Interface

    def height(self) -> int:
        return self._height

    def fee_rate_sat_vb(self) -> int:
        return self._fee_rate

    def address_utxos(self, address: str) -> list[Utxo]:
        out = []
        for key, rec in self._utxos.items():
            if rec["address"] == address:
                txid_hex, vout = key.rsplit(":", 1)
                out.append(Utxo(txid_hex=txid_hex, vout=int(vout),
                                value_sat=rec["value_sat"], address=address,
                                height=rec["height"]))
        return sorted(out, key=lambda u: (u.height, u.txid_hex))

    def broadcast(self, tx: Transaction) -> str:
        """Validieren + verbuchen. Inputs müssen im Pool liegen und signiert sein."""
        # 1) Inputs prüfen
        total_in = 0
        spent_keys = []
        for i, inp in enumerate(tx.inputs):
            key = f"{internal_to_txid_hex(inp.prev_txid)}:{inp.prev_vout}"
            rec = self._utxos.get(key)
            if rec is None:
                raise ValueError(f"Input {i}: unbekannte/gespendete Utxo {key}")
            if not inp.signature or not inp.pubkey:
                raise ValueError(f"Input {i}: nicht signiert")
            sighash = bip143_sighash(tx, i, rec["script"], rec["value_sat"])
            if not verify(inp.pubkey, sighash, inp.signature):
                raise ValueError(f"Input {i}: Signatur ungültig ({key})")
            total_in += rec["value_sat"]
            spent_keys.append(key)

        # 2) Summenprüfung
        total_out = sum(o.value_sat for o in tx.outputs)
        if total_out > total_in:
            raise ValueError(f"Outputs ({total_out}) > Inputs ({total_in})")
        for o in tx.outputs:
            if len(o.script_pubkey) != 22 or o.script_pubkey[0] != 0x00:
                raise ValueError("Nur P2WPKH-Outputs unterstützt (sim)")

        # 3) Verbuchen
        txid_hex = tx.txid()
        self._txs[txid_hex] = [(vout, o.value_sat) for vout, o in enumerate(tx.outputs)]
        for key in spent_keys:
            del self._utxos[key]
        for vout, o in enumerate(tx.outputs):
            prog = o.script_pubkey[2:]
            address = bech32_encode(self._hrp, 0, prog)
            self._utxos[f"{txid_hex}:{vout}"] = {
                "value_sat": o.value_sat,
                "script": o.script_pubkey,
                "address": address,
                "height": self._height,   # Mempool auf aktueller Höhe
            }
        self._save_state()
        return txid_hex

    # ------------------------------------------------------------ Sim-spezifisch

    def tx_outputs(self, txid_hex: str) -> list[tuple[int, int]]:
        """[(vout, value_sat)] einer broadcasteten Tx – auch wenn schon gespendet."""
        return self._txs.get(txid_hex, [])

    def mine(self, n: int = 1) -> None:
        """n Blöcke aufschlagen -> Bestätigungen zählen hoch."""
        if n < 1:
            raise ValueError("mine: n >= 1")
        self._height += n
        self._save_state()

    def confirmations(self, utxo: Utxo) -> int:
        return max(0, self._height - utxo.height + 1)

    def faucet_address(self) -> str:
        return self._faucet_keys.peek_external(0)[0]

    def fund(self, address: str, value_sat: int) -> str:
        """Faucet zahlt `value_sat` an `address` (Change zurück an Faucet)."""
        if value_sat < 546:
            raise ValueError("fund: unter Dust-Limit")
        _, script = _addr_script(address, self._hrp)
        faucet_addr = self.faucet_address()
        # größte Faucet-Utxos zuerst
        candidates = sorted(self.address_utxos(faucet_addr),
                            key=lambda u: -u.value_sat)
        selected, total = [], 0
        for u in candidates:
            selected.append(u)
            total += u.value_sat
            if total >= value_sat:
                break
        if total < value_sat:
            raise ValueError("Faucet hat nicht genug Coins")

        inputs = [TxInput(txid_hex_to_internal(u.txid_hex), u.vout) for u in selected]
        outputs = [TxOutput(value_sat, script)]
        change = total - value_sat
        if change >= 10_000:  # sonst Change einbehalten (Fee)
            _, cscript = _addr_script(faucet_addr, self._hrp)
            outputs.append(TxOutput(change, cscript))

        tx = Transaction(inputs=inputs, outputs=outputs)
        for i, u in enumerate(selected):
            priv = self._faucet_priv[u.address]
            _, iscript = _addr_script(u.address, self._hrp)
            sign_input(tx, i, iscript, u.value_sat, priv)
        return self.broadcast(tx)

    def faucet_balance(self) -> int:
        return sum(u.value_sat for u in self.address_utxos(self.faucet_address()))


def _h160(address: str) -> bytes:
    from ..chain.encoding import bech32_decode
    _, witver, prog = bech32_decode(address)
    assert witver == 0 and len(prog) == 20
    return prog


def _addr_script(address: str, hrp: str):
    """(hrp, script) – prüft nur, dass die Adresse zum erwarteten HRP passt."""
    from ..chain.encoding import address_to_script
    a_hrp, script = address_to_script(address)
    if a_hrp != hrp:
        raise ValueError(f"Adresse {address} hat HRP {a_hrp!r}, erwartet {hrp!r}")
    return a_hrp, script