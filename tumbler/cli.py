"""CLI: python -m tumbler <kommando>

Kommandos:
  init      Session anlegen (Deposit-Adressen ableiten)
  deposit   Coins einsammeln (sim: Faucet füllt automatisch)
  mix       Mixing-Runden abarbeiten
  status    Session-Zusammenfassung
  faucet    (sim) Faucet-Adresse + Guthaben anzeigen

Schlüssel-Quellen (--seed HEX | --mnemonic "..." | --xprv ...):
  Die Session speichert die Quelle im JSON – wer sie hat, kann mitlesen.
  Für echte Coins: eigene Quelle + eigene Wallet-Software am Ende.
"""

from __future__ import annotations

import argparse
import json
import sys

from .backends.base import make_backend
from .engine import TumblerConfig, TumblerEngine, keychain_from_source


def _btc(sat: int) -> str:
    return f"{sat / 1e8:.8f} BTC"


def build_engine(args) -> tuple[TumblerEngine, dict]:
    if args.backend == "sim":
        # Faucet-Seed des Sim-Chains ist Chain-Infrastruktur, NICHT der Wallet-Seed
        # (sonst wäre die Faucet-Adresse gleichzeitig Deposit-Adresse[0]).
        # State-Pfad: Chain überlebt Prozess-Neustarts (deposit und mix sind
        # separate Aufrufe) – liegt neben den Session-Files.
        from pathlib import Path as _P
        state_path = _P(args.sessions) / "sim_chain.json"
        backend = make_backend("sim", state_path=state_path)
    else:
        server = args.server or "electrum.blockstream.info"
        port = int(args.port) if args.port else 50002
        backend = make_backend("electrum", server=f"{server}:{port}")

    if args.xprv:
        source = {"type": "xprv", "value": args.xprv}
    elif args.mnemonic:
        source = {"type": "mnemonic", "value": args.mnemonic}
    else:
        seed_hex = args.seed_hex or ("11" * 32)
        source = {"type": "seed_hex", "value": seed_hex}

    keychain = keychain_from_source(source, hrp=getattr(backend, "_hrp", "bc"))
    config = TumblerConfig(amount_sat=args.amount, denom_sat=args.denom,
                           rounds=args.rounds, min_conf=args.min_conf,
                           delay_blocks=args.delay_blocks)
    engine = TumblerEngine(backend, keychain, config, sessions_dir=args.sessions)
    return engine, source


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tumbler", description="Bitcoin-Tumbler (P2WPKH, stdlib only)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--backend", choices=["sim", "electrum"], default="sim")
        p.add_argument("--server", help="electrum host[:port] (Default: electrum.blockstream.info)")
        p.add_argument("--port", type=int, help="electrum Port (Default: 50002)")
        p.add_argument("--seed-hex", dest="seed_hex", help="Wallet-Seed, 64 Hex-Zeichen")
        p.add_argument("--mnemonic", help="BIP39-Mnemonic")
        p.add_argument("--xprv", help="xprv (Master oder Account)")
        p.add_argument("--sessions", default="sessions", help="Session-Verzeichnis")

    def money(p):
        p.add_argument("--amount", type=int, default=10_000_000, help="Ziel-Einzahlung in sat")
        p.add_argument("--denom", type=int, default=250_000, help="Denomination in sat")
        p.add_argument("--rounds", type=int, default=3)
        p.add_argument("--min-conf", dest="min_conf", type=int, default=1)
        p.add_argument("--delay-blocks", dest="delay_blocks", type=int, default=6)

    p_init = sub.add_parser("init", help="Session anlegen")
    common(p_init); money(p_init)
    p_init.add_argument("name")

    p_dep = sub.add_parser("deposit", help="Coins einsammeln")
    common(p_dep); money(p_dep)
    p_dep.add_argument("name")

    p_mix = sub.add_parser("mix", help="Mixing-Runden ausführen")
    common(p_mix); money(p_mix)
    p_mix.add_argument("name")

    p_st = sub.add_parser("status", help="Session-Zusammenfassung")
    common(p_st); money(p_st)
    p_st.add_argument("name")

    p_fa = sub.add_parser("faucet", help="(sim) Faucet-Info")
    common(p_fa); money(p_fa)

    args = ap.parse_args(argv)

    if args.cmd == "faucet":
        engine, _ = build_engine(args)
        b = engine.backend
        print(f"Faucet-Adresse: {b.faucet_address()}")
        print(f"Guthaben:       {_btc(b.faucet_balance())}")
        print(f"Höhe:           {b.height()}")
        return 0

    engine, source = build_engine(args)

    if args.cmd == "init":
        s = engine.create_session(args.name, key_source=source)
        print(f"Session '{s['name']}' angelegt (State {s['state']}).")
        print("Deposit-Adressen:")
        for a in s["deposit_addresses"]:
            print(f"  {a}")
        return 0

    if args.cmd == "deposit":
        s = engine.deposit(args.name)
        total = sum(d["value_sat"] for d in s["deposits"])
        print(f"Eingezahlt: {_btc(total)} in {len(s['deposits'])} Utxos -> State {s['state']}")
        return 0

    if args.cmd == "mix":
        s = engine.mix(args.name)
        for rl in s["rounds_log"]:
            print(f"Runde {rl['round']}: txid {rl['txid'][:16]}…  "
                  f"{rl['n_in']} In -> {rl['n_out']} Out, Fee {_btc(rl['fee_sat'])}")
        cur = sum(d["value_sat"] for d in s["deposits"])
        print(f"Fertig: State {s['state']}, {len(s['withdrawals'])} Auszahl-Adressen, "
              f"Auszahlung {_btc(cur)}")
        return 0

    if args.cmd == "status":
        st = engine.status(args.name)
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0

    ap.error("unbekanntes Kommando")


if __name__ == "__main__":
    sys.exit(main())