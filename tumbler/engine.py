"""Mixer-Engine: Session-State-Maschine über einem ChainBackend.

States:  NEW -> DEPOSITING -> MIXING -> DONE

Ablauf:
1. create_session(): Deposit-Adressen aus external chain (0/i) ableiten.
2. deposit():        Utxos auf den Deposit-Adressen einsammeln (sim: Faucet
                     füllt in Denomination-Chunks). State -> DEPOSITING.
3. mix():            pro Runde ALLE aktuellen Utxos als Inputs, Outputs =
                     frische Denomination-Chunks auf neue internal-chain-
                     Adressen (cross-matched: Deposit-Adressen tauchen nie
                     wieder als Output-Adressen auf). Zwischen Runden:
                     Delay (sim: Blöcke mine(n), electrum: sleep).
4. Nach der letzten Runde: State -> DONE, Auszahl-Utxos gehören dem Nutzer.

Sessions liegen als JSON in sessions/<name>.json. Privkeys werden NICHT
gespeichert, sondern deterministisch aus key_source + Indizes abgeleitet.
"""

from __future__ import annotations

import json
import math
import random
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .chain.bip32 import (HDKey, KeyChain, master_from_seed,
                          seed_from_mnemonic)
from .chain.encoding import address_to_script
from .chain.tx import Transaction, TxInput, TxOutput, estimate_vsize, sign_input, txid_hex_to_internal

DUST_SAT = 546


@dataclass
class TumblerConfig:
    amount_sat: int = 10_000_000   # Ziel-Einzahlungsgesamt
    denom_sat: int = 250_000       # Denomination (Chunk-Größe) der Mixing-Outputs
    rounds: int = 3                # Mixing-Runden
    min_conf: int = 1              # Mindestbestätigungen
    delay_blocks: int = 6          # Delay zwischen Runden (sim: Blöcke)
    delay_seconds: int = 60        # Delay zwischen Runden (electrum: Sekunden)


def keychain_from_source(source: dict, hrp: str = "bc") -> KeyChain:
    """key_source = {"type": "seed_hex"|"xprv"|"mnemonic", "value": "..."}"""
    t, v = source["type"], source["value"]
    if t == "seed_hex":
        master = master_from_seed(bytes.fromhex(v))
    elif t == "mnemonic":
        master = master_from_seed(seed_from_mnemonic(" ".join(v.split())))
    elif t == "xprv":
        master = HDKey.from_xprv(v)
    else:
        raise ValueError(f"key_source: unbekannter Typ {t!r}")
    return KeyChain(master, "m/84'/0'/0'", hrp=hrp)


class TumblerEngine:
    def __init__(self, backend, keychain: KeyChain, config: TumblerConfig | None = None,
                 sessions_dir: str | Path = "sessions", rng: random.Random | None = None):
        self.backend = backend
        self.keychain = keychain
        self.config = config or TumblerConfig()
        self.dir = Path(sessions_dir)
        self.rng = rng or random.Random()

    # ------------------------------------------------------------ Session-IO

    def _path(self, name: str) -> Path:
        return self.dir / f"{name}.json"

    def load(self, name: str) -> dict:
        p = self._path(name)
        if not p.exists():
            raise FileNotFoundError(f"Session '{name}' nicht gefunden ({p})")
        return json.loads(p.read_text(encoding="utf-8"))

    def save(self, session: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self._path(session["name"]).write_text(
            json.dumps(session, indent=2), encoding="utf-8")

    # ------------------------------------------------------------ Adressen/Keys

    def _deposit_addresses(self, session: dict) -> list[str]:
        """Adressen aller Deposit-Adressen der Session."""
        return [self.keychain.peek_external(i)[0] for i in session["deposit_indices"]]

    def _priv_by_address(self, session: dict) -> dict[str, int]:
        m = {}
        for i in session["deposit_indices"]:
            addr, priv = self.keychain.peek_external(i)
            m[addr] = priv
        for w in session.get("withdrawals", []):
            addr, priv = self.keychain.peek_internal(w["index"])
            m[addr] = priv
        return m

    def _conf(self, u) -> int:
        """Bestätigungen eines Utxo (backend-unabhängig über height())."""
        if not u.height:
            return 0
        return max(0, self.backend.height() - u.height + 1)

    # ------------------------------------------------------------ Schritte

    def create_session(self, name: str, key_source: dict | None = None) -> dict:
        n_dep = min(5, max(2, math.ceil(self.config.amount_sat / self.config.denom_sat)))
        session = {
            "name": name,
            "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "state": "NEW",
            "backend": self.backend.name,
            "config": asdict(self.config),
            "key_source": key_source or {"type": "seed_hex", "value": "00" * 32},
            "deposit_indices": list(range(n_dep)),
            "deposit_addresses": [self.keychain.peek_external(i)[0] for i in range(n_dep)],
            "withdrawals": [],          # [{"index", "address", "round"}]
            "deposits": [],             # aktuelle Utxo-Menge nach dem Deposit
            "rounds_log": [],
        }
        self.save(session)
        return session

    def deposit(self, name: str) -> dict:
        """Coins einsammeln. sim-Backend füllt per Faucet in Denomination-Chunks."""
        s = self.load(name)
        cfg = TumblerConfig(**s["config"])
        addrs = self._deposit_addresses(s)

        def confirmed_deposits():
            out = []
            for a in addrs:
                for u in self.backend.address_utxos(a):
                    if self._conf(u) >= cfg.min_conf:
                        out.append({"txid": u.txid_hex, "vout": u.vout,
                                    "value_sat": u.value_sat, "address": a,
                                    "height": u.height})
            return out

        deps = confirmed_deposits()
        total = sum(d["value_sat"] for d in deps)

        # sim: Faucet füllt auf, bis Ziel erreicht (Chunks à denom, round-robin)
        if total < cfg.amount_sat and hasattr(self.backend, "fund"):
            chunk = cfg.denom_sat
            remaining = cfg.amount_sat - total
            idx = 0
            while remaining > 0:
                pay = min(chunk, remaining)
                addr = addrs[idx % len(addrs)]
                self.backend.fund(addr, pay)
                if hasattr(self.backend, "mine"):
                    self.backend.mine(cfg.min_conf)
                remaining -= pay
                idx += 1
            deps = confirmed_deposits()
            total = sum(d["value_sat"] for d in deps)

        if total < cfg.amount_sat:
            raise RuntimeError(
                f"Deposit unvollständig: {total} sat von {cfg.amount_sat} sat "
                f"-- Coins an die Deposit-Adressen senden (oder sim-Backend nutzen)")

        s["deposits"] = deps
        s["state"] = "DEPOSITING"
        self.save(s)
        return s

    def mix(self, name: str) -> dict:
        """Alle Runden abarbeiten: Inputs = aktuelle Utxos, Outputs = frische
        Denomination-Chunks auf neue internal-chain-Adressen."""
        s = self.load(name)
        cfg = TumblerConfig(**s["config"])
        if s["state"] not in ("DEPOSITING", "MIXING"):
            raise RuntimeError(f"mix: Session '{name}' ist im State {s['state']!r} "
                               f"(zuerst 'deposit')")
        s["state"] = "MIXING"
        self.save(s)

        current = [dict(d) for d in s["deposits"]]   # {"txid","vout","value_sat","address"}
        privs = self._priv_by_address(s)
        rate = self.backend.fee_rate_sat_vb()

        for r in range(1, cfg.rounds + 1):
            if not current:
                raise RuntimeError(f"mix: Runde {r} hat keine Inputs")
            rr = random.Random(f"{name}:round:{r}")   # reproduzierbar pro Session
            inputs_src = list(current)
            rr.shuffle(inputs_src)

            n_in = len(inputs_src)
            total_in = sum(d["value_sat"] for d in inputs_src)

            # Outputs: Chunks à denom, letzter Chunk nimmt Rest (inkl. Fee-Abzug)
            k = max(1, total_in // cfg.denom_sat)
            fee = estimate_vsize(n_in, k) * rate
            out_total = total_in - fee
            if out_total < DUST_SAT * k:
                raise RuntimeError(f"mix: Runde {r}: zu wenig für Fee ({fee} sat)")
            base = out_total // k
            chunks = [base] * k
            chunks[-1] += out_total - base * k

            # frische Auszahl-Adressen (internal chain)
            new_addrs = []
            for _ in chunks:
                addr, _priv = self.keychain.next_internal()
                new_addrs.append(addr)
            w_index_base = len(s["withdrawals"])
            for j, addr in enumerate(new_addrs):
                s["withdrawals"].append({"index": w_index_base + j, "address": addr,
                                         "round": r})

            tx = Transaction(
                inputs=[TxInput(txid_hex_to_internal(d["txid"]), d["vout"]) for d in inputs_src],
                outputs=[TxOutput(v, address_to_script(a)[1]) for v, a in zip(chunks, new_addrs)],
            )
            for i, d in enumerate(inputs_src):
                _, script = address_to_script(d["address"])
                sign_input(tx, i, script, d["value_sat"], privs[d["address"]])

            txid = self.backend.broadcast(tx)

            # Delay zwischen Runden (sim: Blöcke mine(n); electrum: sleep)
            if r < cfg.rounds:
                if hasattr(self.backend, "mine"):
                    self.backend.mine(cfg.delay_blocks)
                else:
                    time.sleep(cfg.delay_seconds)

            s["rounds_log"].append({
                "round": r, "txid": txid, "n_in": n_in, "n_out": k,
                "total_in_sat": total_in, "fee_sat": fee,
                "output_addresses": new_addrs,
            })
            # aktuelle Utxos = die frischen Outputs (vom Backend neu einscannen)
            current = []
            for j, addr in enumerate(new_addrs):
                for u in self.backend.address_utxos(addr):
                    if u.txid_hex == txid and u.vout == j:
                        current.append({"txid": u.txid_hex, "vout": u.vout,
                                        "value_sat": u.value_sat, "address": addr})
            privs.update({a: self.keychain.peek_internal(w_index_base + j)[1]
                          for j, a in enumerate(new_addrs)})

        s["deposits"] = current   # finale Auszahl-Utxos
        s["state"] = "DONE"
        self.save(s)
        return s

    def status(self, name: str) -> dict:
        s = self.load(name)
        cfg = TumblerConfig(**s["config"])
        if s["state"] == "DONE":
            cur_total = sum(d["value_sat"] for d in s["deposits"])
        else:
            cur_total = sum(self._deposit_value(s, cfg))
        return {
            "name": name, "state": s["state"], "backend": s["backend"],
            "amount_target_sat": cfg.amount_sat,
            "denom_sat": cfg.denom_sat, "rounds": cfg.rounds,
            "deposit_addresses": s["deposit_addresses"],
            "n_withdrawal_addresses": len(s["withdrawals"]),
            "current_utxos": len(s["deposits"]),
            "current_total_sat": cur_total,
            "rounds_log": s["rounds_log"],
        }

    def _deposit_value(self, s: dict, cfg) -> list[int]:
        vals = []
        for a in self._deposit_addresses(s):
            for u in self.backend.address_utxos(a):
                if self._conf(u) >= cfg.min_conf:
                    vals.append(u.value_sat)
        return vals