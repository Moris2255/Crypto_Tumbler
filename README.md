# KryptoTumbler

A Bitcoin tumbler (mixer) written in **pure Python 3.12 — zero external dependencies**.
Coins are deposited, pushed through several mixing rounds onto fresh withdrawal
addresses, and come back out without deposit and withdrawal being linkable on-chain anymore.

> ⚠️ Honest scope: this breaks *address linkability* for outside observers. A solo run has no
> anonymity set (no CoinJoin peers), so it is a working foundation + learning project, not a
> "hide from the Feds" device. See [Security notes](#security-notes).

## How the washing works

1. **init** — create a session: the tumbler derives 2–5 fresh *deposit addresses*
   (external chain `m/84'/0'/0'/i`). Coins flowing to these addresses belong to the user.
2. **deposit** — collect: the engine gathers all confirmed UTXOs of the deposit addresses
   (in the sim backend a faucet automatically funds them in denomination chunks). State: `NEW → DEPOSITING`.
3. **mix** — rounds: per round, inputs are pseudo-randomly shuffled
   (`random.Random("<name>:round:<r>")`), split into equal denomination chunks and paid to
   fresh *withdrawal addresses* (internal chain `m/84'/0'/0'/1/i`). A delay sits between rounds
   (`--delay-blocks` in sim, `--delay-seconds` logic in the engine). State: `DEPOSITING → MIXING → DONE`.
4. **Withdrawal** — after DONE the coins sit on internal addresses that cannot be linked to the
   deposit addresses from the outside (the internal chain is private; only whoever holds the seed knows them).

Example math from the selftest: target 2,000,000 sat, denom 500,000, 2 rounds →
round 1: 4 in → 4 out (fee 406 sat), round 2: 3 in → 3 out (fee 375 sat) → final balance
1,999,219 sat = target − fees.

## Backends

| Backend    | Purpose | Details |
|------------|---------|---------|
| `sim`      | Everything offline, no dependencies | Simulated chain in RAM: faucet with a 50 BTC genesis UTXO, UTXO pool, broadcast validates inputs + BIP143 signatures, `mine(n)` for confirmations. State is persisted as JSON (`sessions/sim_chain.json`) so `deposit` and `mix` can be separate process invocations. |
| `electrum` | Real chain | Newline-delimited JSON-RPC 1.0 over an SSL socket (default: `electrum.blockstream.info:50002`). `blockchain.address.listunspent`, `block.headers.subscribe`, `transaction.broadcast`. *Import-verified, not live-tested against a real server yet.* |

## Crypto layer (all stdlib)

- **secp256k1**: EC math, RFC 6979 nonces, DER signatures with low-S normalization
- **BIP32/39/44/49**: HD wallet `m/84'/0'/0'`, mnemonic → seed (PBKDF2-HMAC-SHA512)
- **tx.py**: P2WPKH transactions, BIP143 sighash, fee/vSize estimation
- **encoding.py**: Base58Check, Bech32 (BIP173), RIPEMD-160 with a pure-Python fallback

## Usage

```bash
# Sim backend (offline, faucet funds automatically):
python -m tumbler faucet                                   # Faucet info
python -m tumbler init myrun --amount 10000000             # Create session
python -m tumbler deposit myrun                            # Collect coins
python -m tumbler mix myrun                                # Mixing rounds
python -m tumbler status myrun                             # Summary (JSON)

# Important flags:
#   --amount SAT        Target deposit in sat (default 10_000_000 = 0.1 BTC)
#   --denom SAT         Denomination of the chunks (default 250_000)
#   --rounds N          Mixing rounds (default 3)
#   --min-conf N        Minimum confirmations for deposits (default 1)
#   --delay-blocks N    Blocks between rounds (sim; default 6)
#   --sessions DIR      Session directory (default "sessions")

# Key sources:
python -m tumbler init x --seed-hex <64 hex>               # raw seed
python -m tumbler init x --mnemonic "abandon abandon ..."  # BIP39
python -m tumbler init x --xprv xprv...                    # master or account xprv

# Real chain:
python -m tumbler deposit x --backend electrum [--server host[:port]]
```

Note: `python -I` strips the cwd from `sys.path` — use plain `python` for `-m tumbler`
(the selftest handles its own paths).

## Security notes

- **The session JSON contains the key source** (`key_source`: seed/mnemonic/xprv in plaintext,
  so addresses/keys can be re-derived). The sessions directory and `sim_chain.json` are therefore
  valuable — protect access or wipe them after DONE.
- **Faucet seed ≠ wallet seed**: in the sim backend the faucet seed is chain infrastructure.
  Using the same seed for both would make the faucet address identical to deposit address[0]
  and the 50 BTC genesis would count as a deposit (hence the CLI always gives the sim faucet
  its own default seed).
- **Unlinkability**: withdrawal addresses (internal chain) are disjoint from deposit addresses
  (external chain) — verified in the selftest. Real anonymity additionally requires delays,
  uniform denominations and CoinJoin neighbors.
- **Determinism**: same seeds + same session name → identical txids (RFC 6979 + per-round
  shuffle seed). Handy for tests; on a real chain reproducible behavior is not a feature but a weakness.

## Selftest

```bash
python -I tests/selftest.py     # exit 0 = all passed
```

53 checks in 5 sections: secp256k1 (sign/verify, low-S, WIF), BIP32/39
(official vectors incl. Trezor seed + BIP173 decode vector), tx layer
(build/sign P2WPKH, BIP143 verified manually, tamper test), E2E sim mixing
(init → deposit → mix → DONE, unlinkability, faucet balance, per-round fee math)
and reproducibility (same seed → same txids).

Individual sections: `python tests/test_secp256k1.py`, `python tests/test_bip32.py`.

## Structure

```
tumbler/
  chain/          secp256k1, bip32 (HD + BIP39), tx (P2WPKH/BIP143), encoding (Base58/Bech32)
  backends/       base.py (interface), sim.py (simulated chain), electrum.py (JSON-RPC/SSL)
  engine.py       Session state machine, rounds, denomination chunks, fees
  cli.py          argparse: init/deposit/mix/status/faucet
tests/            report.py, test_secp256k1.py, test_bip32.py, selftest.py
sessions/         (at runtime) session JSONs + sim_chain.json
```

*Note: code comments and CLI help strings are still in German; the README is the English entry point.*