"""BIP32-Tests: offizieller Testvektor 1 (seed 000102...0f) + Roundtrips."""

from __future__ import annotations

SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

# Offizielle BIP32-Spezifikation, Testvektor 1:
MASTER_XPRV = ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChk"
               "VvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi")
M0H_XPRV = ("xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4"
            "cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7")


def run(rep) -> None:
    from tumbler.chain.bip32 import (HDKey, KeyChain, derive_path, master_from_seed,
                                     seed_from_mnemonic)

    rep.section("bip32")

    # 1) Master aus Seed -> offizieller xprv
    master = master_from_seed(SEED)
    rep.eq(master.to_xprv(), MASTER_XPRV, "Master-xprv (BIP32-Vektor 1)")

    # 2) m/0H -> offizieller xprv
    m0h = derive_path(master, "m/0h")
    rep.eq(m0h.to_xprv(), M0H_XPRV, "m/0H-xprv (BIP32-Vektor 1)")

    # 3) from_xprv-Roundtrip
    back = HDKey.from_xprv(M0H_XPRV)
    rep.eq(back.privkey, m0h.privkey, "xprv-Roundtrip privkey")
    rep.eq(back.chain_code, m0h.chain_code, "xprv-Roundtrip chain_code")
    rep.eq((back.depth, back.index), (m0h.depth, m0h.index), "xprv-Roundtrip depth/index")

    # 4) BIP39: bekannter Mnemonic-Seed (Trezor-Vektor, 12 Wörter, ohne Passphrase)
    mnemonic = ("abandon abandon abandon abandon abandon abandon abandon abandon "
                "abandon abandon abandon about")
    seed39 = seed_from_mnemonic(mnemonic)
    rep.eq(len(seed39), 64, "BIP39-Seed-Länge 64")
    # Trezor-Testvektor (passphrase 'TREZOR', vectors.json, Eintrag 1):
    seed_trezor = seed_from_mnemonic(mnemonic, "TREZOR")
    rep.eq(seed_trezor.hex(),
           "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e534955"
           "31f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
           "BIP39-Trezor-Seed (Vektor 1, Passphrase TREZOR)")

    # 5) KeyChain: externe/interne Adressen deterministisch + peek == next
    kc = KeyChain(master, "m/84'/0'/0'", hrp="bc")
    a0, p0 = kc.peek_external(0)
    a1, _ = kc.next_external()
    rep.eq(a0, a1, "peek_external(0) == next_external()")
    rep.ok("Adresse bc1-Präfix", a0.startswith("bc1"))
    i0, pi0 = kc.peek_internal(0)
    rep.ok("internal != external Adresse", i0 != a0)
    # Regression (früher verifiziert):
    rep.eq(a0, "bc1qpux3z758ulsxg69eptaakukraanqwtdxe5yy4c",
           "KeyChain ext[0] aus Vektor-1-Seed (Regression)")

    # 6) bech32: Roundtrip + offizieller BIP173-Vektor
    from tumbler.chain.encoding import bech32_decode, p2wpkh_address
    prog = bytes(range(20))
    rep.eq(bech32_decode(p2wpkh_address(prog)), ("bc", 0, prog), "bech32 Roundtrip")
    rep.eq(bech32_decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
           ("bc", 0, bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")),
           "BIP173-Decode-Vektor")


if __name__ == "__main__":
    from report import Report, bootstrap
    bootstrap()
    rep = Report()
    run(rep)
    raise SystemExit(0 if rep.summary() else 1)