# CryptoTumbler – PLAN

Python-CLI-Tumbler für Bitcoin (P2WPKH), stdlib only.
Backends: `sim` (Simulation ohne Dependencies) und `electrum` (echte Chain via Electrum-RPC).

Prüfbefehl: `python -I tests/selftest.py` → **53/53 Checks, exit 0** (2026-12-10)

## Schritte

- [x] PLAN.md anlegen
- [x] Projektstruktur + tumbler/__init__.py
- [x] chain/secp256k1.py (EC-Mathematik, Sign/Verify) – verifiziert
- [x] chain/bip32.py (HD-Wallet-Ableitung xprv → Adressen) – BIP32-Vektor 1 master + m/0H ✓
- [x] chain/tx.py (Tx-Serialisierung, Sighash für P2WPKH) – Signatur-Verify im selftest ✓
- [x] ~~chain/psbt.py~~ → entfällt: tx.sign_input signiert P2WPKH direkt (kein PSBT nötig)
- [x] backends/base.py (Schnittstelle)
- [x] backends/sim.py (Simulations-Chain: Blöcke, UTXOs, Txs; JSON-Persistenz für CLI)
- [x] backends/electrum.py (Electrum-RPC über SSL-Socket) – Import geprüft, nicht live getestet
- [x] engine.py (Mixing-Logik: Runden, Denoms, Delays, Session-State)
- [x] cli.py (init / deposit / mix / status / faucet)
- [x] tests/test_secp256k1.py + test_bip32.py (bekannte Vektoren) – 11/11 bzw. 13/13 standalone ✓
- [x] tests/selftest.py (E2E: komplette Sim-Mixing-Runde)
- [x] Selbsttest ausführen und bestehen lassen – 53/53, exit 0; CLI-Smoke faucet→init→deposit→mix→status ✓
- [x] README.md

## Vorher/Nachher (am Ende ausfüllen)

### Vorher (Anfang der Aufgabe)
- Nur ein Sprachfundus: kein Projektordner, keine Dateien.

### Nachher (fertig)
Lauffähiger Bitcoin-Tumbler im Projektordner (Repo-Root):

| Bereich | Ergebnis |
|---|---|
| Krypto-Layer | secp256k1 (RFC 6979, Low-S), BIP32/39/44 (m/84'/0'/0'), P2WPKH-Txs + BIP143, Base58Check/Bech32 – alles stdlib |
| Backends | `sim` (offline, Faucet 50 BTC, validierender Broadcast, JSON-Persistenz) und `electrum` (JSON-RPC über SSL) |
| Engine | Session-State NEW→DEPOSITING→MIXING→DONE, Denomination-Chunks, per-Runden-Shuffle, Fee-Schätzung, Delay zwischen Runden |
| CLI | `python -m tumbler init/deposit/mix/status/faucet` mit --seed-hex/--mnemonic/--xprv |
| Tests | 53/53 im Selbsttest (offizielle BIP-Vektoren, Tamper-Test, E2E-Bilanz, Unlinkability, Reproduzierbarkeit) |

### Bugfixes auf dem Weg dorthin
1. **Bech32-Decode**: Padding-Check prüfte Byte-Werte ≥ 32 statt Rest-Bits → fast jede Adresse "ungültig". Jetzt korrekter Bit-Padding-Check + witprog-Längenprüfung (2–40).
2. **BIP39-Trezor-Vektor**: aus dem Kopf abgeschrieben war er nach ~Byte 12 falsch; Quelle = trezor/python-mnemonic vectors.json (das Spec-Mediawiki verlinkt nur noch hin).
3. **Seed-Kollision Faucet/Wallet**: gleicher Seed für SimChain und Wallet → Faucet-Adresse == Deposit-Adresse[0], 50 BTC Genesis zählte als Deposit, mix() produzierte 10 000 Outputs (≈6 min/Runde). Fix: CLI gibt dem Sim-Faucet immer einen eigenen Default-Seed; Selbsttest nutzt getrennte Seeds.
4. **SimChain flüchtig**: deposit und mix sind separate CLI-Prozesse → Chain war leer. Fix: JSON-Persistenz `sessions/sim_chain.json` (atomic write).
5. **CLI-Namespace**: `status`/`faucet` hatten keine Money-Flags, build_engine las aber args.amount → AttributeError. Fix: money() auf alle Subparser.
6. **Test-Design**: Runden-Outputs sind in Folgerunden gespendet → Prüfer nutzt jetzt SimChain.tx_outputs()-Historie statt UTXO-Pool; Checkname ∩/∅ durch ASCII ersetzt (cp1252-Konsole).

### So sieht man das Ergebnis
```bash
# im Repo-Root:
python -I tests/selftest.py          # 53/53, exit 0
python -m tumbler faucet             # Faucet-Adresse + Guthaben (sim)
python -m tumbler init demo --amount 10000000
python -m tumbler deposit demo
python -m tumbler mix demo           # Runden mit txids + Fees
python -m tumbler status demo        # Session-JSON
```