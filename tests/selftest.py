"""Selbsttest: python -I tests/selftest.py

1. secp256k1-Tests   (Sign/Verify, Low-S, WIF)
2. bip32-Tests       (offizielle Vektoren, BIP39-Trezor-Vektor, KeyChain)
3. tx-Layer          (P2WPKH bauen + signieren, BIP143 manuell verifizieren, Tamper)
4. E2E sim-Mixing    (init -> deposit -> mix -> DONE, Unlinkability, Faucet-Bilanz)
5. Reproduzierbarkeit(zweiter Lauf gleicher Seeds -> gleiche txids)

Exit-Code: 0 = alles bestanden, 1 = mindestens ein FAIL.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

# python -I streicht das Skript-Dir aus sys.path -> selbst ergänzen,
# BEVOR report/tumbler importiert werden.
_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parent), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from report import Report  # noqa: E402


# ------------------------------------------------------------------ tx-Layer

def test_tx_layer(rep: Report) -> None:
    from tumbler.backends.sim import SimChain
    from tumbler.chain.bip32 import KeyChain, master_from_seed
    from tumbler.chain.encoding import address_to_script
    from tumbler.chain.secp256k1 import verify
    from tumbler.chain.tx import (Transaction, TxInput, TxOutput, bip143_sighash,
                                  sign_input, txid_hex_to_internal)

    rep.section("tx-Layer (P2WPKH, BIP143)")

    sim = SimChain(seed=bytes.fromhex("33" * 32))
    kc = KeyChain(master_from_seed(bytes.fromhex("44" * 32)), "m/84'/0'/0'", hrp="bc")
    pay_addr, _ = kc.next_external()

    sim.fund(pay_addr, 1_000_000)
    sim.mine(1)
    utxos = sim.address_utxos(pay_addr)
    rep.eq(len(utxos), 1, "fund erzeugt genau eine Utxo")
    u = utxos[0]

    dest, _ = kc.next_external()
    _, script = address_to_script(dest)
    _, pay_script = address_to_script(pay_addr)
    tx = Transaction(inputs=[TxInput(txid_hex_to_internal(u.txid_hex), u.vout)],
                     outputs=[TxOutput(900_000, script)])
    sign_input(tx, 0, pay_script, u.value_sat, kc.peek_external(0)[1])

    # manuelle BIP143-Verifikation (unabhängig vom Backend)
    sighash = bip143_sighash(tx, 0, pay_script, u.value_sat)
    rep.ok("BIP143-Signatur verifiziert", verify(tx.inputs[0].pubkey, sighash,
                                                 tx.inputs[0].signature))

    # Tamper: ein Byte der Signatur kippen -> muss scheitern
    sig = bytearray(tx.inputs[0].signature)
    sig[-1] ^= 0x01
    rep.ok("verfälschte Signatur wird abgelehnt",
           not verify(tx.inputs[0].pubkey, sighash, bytes(sig)))

    txid = sim.broadcast(tx)
    rep.eq(txid, tx.txid(), "broadcast liefert tx.txid()")
    outs = sim.address_utxos(dest)
    rep.eq([(o.value_sat, o.txid_hex) for o in outs], [(900_000, txid)],
           "Output korrekt verbucht")


# ------------------------------------------------------------------ E2E-Mixing

def _run_full_flow(rep: Report, sessions_dir: Path, sim_seed_hex: str, key_seed_hex: str,
                   name: str = "e2e", check_details: bool = True) -> dict:
    """Kompletten Lauf init->deposit->mix; gibt die finale Session zurück.

    sim_seed und key_seed MÜSSEN unterschiedliche Wallets sein (wie in der CLI:
    Faucet-Seed ist Chain-Infrastruktur), sonst zählt die Faucet-Genesis als Deposit.
    """
    from tumbler.backends.sim import SimChain
    from tumbler.engine import TumblerConfig, TumblerEngine, keychain_from_source

    sim = SimChain(seed=bytes.fromhex(sim_seed_hex))
    source = {"type": "seed_hex", "value": key_seed_hex}
    kc = keychain_from_source(source, hrp="bc")
    cfg = TumblerConfig(amount_sat=2_000_000, denom_sat=500_000, rounds=2,
                        min_conf=1, delay_blocks=3)
    eng = TumblerEngine(sim, kc, cfg, sessions_dir=sessions_dir)

    s = eng.create_session(name, key_source=source)
    rep.eq(s["state"], "NEW", f"{name}: create_session -> NEW")
    n_dep = len(s["deposit_addresses"])
    rep.ok(f"{name}: {n_dep} Deposit-Adressen", 2 <= n_dep <= 5)

    faucet_before = sim.faucet_balance()
    s = eng.deposit(name)
    dep_total = sum(d["value_sat"] for d in s["deposits"])
    rep.eq(dep_total, cfg.amount_sat, f"{name}: Deposit-Summe == Ziel")
    rep.eq(faucet_before - sim.faucet_balance(), cfg.amount_sat,
           f"{name}: Faucet-Verlust == Deposit-Summe (keine versteckte Fee)")

    s = eng.mix(name)
    rep.eq(s["state"], "DONE", f"{name}: mix -> DONE")
    rep.eq(len(s["rounds_log"]), cfg.rounds, f"{name}: {cfg.rounds} Runden geloggt")

    if check_details:
        # Unlinkability: Auszahl-Adressen disjoint von Deposit-Adressen
        dep_set = set(s["deposit_addresses"])
        w_set = {w["address"] for w in s["withdrawals"]}
        # ASCII-Name: cp1252-Konsole kann kein U+2229
        rep.ok(f"{name}: Auszahl-Adressen disjoint von Deposit-Adressen",
               not (dep_set & w_set))

        # Fee-Rechnung pro Runde: total_in == Summe(Outputs) + fee.
        # tx_outputs() statt address_utxos(): Runden-Outputs sind in Folgerunden
        # schon gespendet und liegen dann nicht mehr im UTXO-Pool.
        for rl in s["rounds_log"]:
            outs = [v for _, v in sim.tx_outputs(rl["txid"])]
            rep.eq(len(outs), rl["n_out"], f"{name}: Runde {rl['round']} Output-Anzahl")
            rep.eq(sum(outs) + rl["fee_sat"], rl["total_in_sat"],
                   f"{name}: Runde {rl['round']} Bilanz (in == out + fee)")
            rep.ok(f"{name}: Runde {rl['round']} Chunks >= Dust",
                   all(v >= 546 for v in outs))

        # finale Bilanz: Ziel - Summe aller Fees
        fees = sum(rl["fee_sat"] for rl in s["rounds_log"])
        rep.eq(sum(d["value_sat"] for d in s["deposits"]), cfg.amount_sat - fees,
               f"{name}: Endstand == Ziel - Fees")

    # Session-Reload + status()
    eng2 = TumblerEngine(sim, kc, cfg, sessions_dir=sessions_dir)
    st = eng2.status(name)
    rep.eq(st["state"], "DONE", f"{name}: Reload -> status DONE")
    return s


def test_e2e(rep: Report) -> None:
    rep.section("E2E sim-Mixing")
    with tempfile.TemporaryDirectory() as td:
        s1 = _run_full_flow(rep, Path(td), "22" * 32, "55" * 32)

        # Reproduzierbarkeit: gleiche Seeds + gleiche Session -> gleiche txids
        rep.section("Reproduzierbarkeit")
        with tempfile.TemporaryDirectory() as td2:
            s2 = _run_full_flow(rep, Path(td2), "22" * 32, "55" * 32, check_details=False)
        rep.eq([r["txid"] for r in s1["rounds_log"]],
               [r["txid"] for r in s2["rounds_log"]],
               "gleicher Seed -> gleiche Mixing-txids")
        rep.eq([(d["txid"], d["vout"], d["value_sat"]) for d in s1["deposits"]],
               [(d["txid"], d["vout"], d["value_sat"]) for d in s2["deposits"]],
               "gleicher Seed -> gleiche finale Utxos")


def main() -> int:
    rep = Report()

    import test_bip32
    import test_secp256k1
    test_secp256k1.run(rep)
    test_bip32.run(rep)
    test_tx_layer(rep)
    test_e2e(rep)

    return 0 if rep.summary() else 1


if __name__ == "__main__":
    raise SystemExit(main())