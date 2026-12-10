"""secp256k1-Tests: Generator-Punkt, Sign/Verify, Low-S, WIF-Roundtrip."""

from __future__ import annotations

import hashlib

# Komprimierter Generator-Punkt G (bekannte Konstante)
G_COMPRESSED = bytes.fromhex(
    "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")


def run(rep) -> None:
    from tumbler.chain.secp256k1 import (N, compress, point_mul, privkey_to_wif,
                                         sign, sign_with_recovery, verify,
                                         wif_to_privkey)

    rep.section("secp256k1")

    # 1) Generator-Punkt
    rep.eq(compress(point_mul(1)).hex(), G_COMPRESSED.hex(), "G-Punkt (privkey=1)")

    # 2) Sign/Verify Roundtrip
    priv = 0xABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789
    pub = compress(point_mul(priv))
    msg = hashlib.sha256(b"tumbler test message").digest()
    sig = sign(priv, msg)
    rep.ok("Signatur verifiziert", verify(pub, msg, sig))

    # 3) Falsche Message -> FAIL
    bad = hashlib.sha256(b"andere message").digest()
    rep.ok("Falsche Message wird abgelehnt", not verify(pub, bad, sig))

    # 4) Low-S (BIP62): s <= N/2
    der2, r_v, s_v, _rec = sign_with_recovery(priv, msg)
    rep.eq(der2, sig, "sign == sign_with_recovery (DER)")
    rep.ok("Low-S (s <= N/2)", s_v <= N // 2 and r_v > 0)

    # 5) Determinismus (RFC 6979): gleicher Key+Msg -> gleiche Signatur
    rep.eq(sign(priv, msg), sig, "RFC6979 deterministisch")

    # 6) WIF-Roundtrip (komprimiert + unkomprimiert)
    wif_c = privkey_to_wif(priv, compressed=True)
    rep.ok("WIF beginnt mit 'K' oder 'L' (komprimiert)", wif_c[0] in "KL")
    rep.eq(wif_to_privkey(wif_c), priv, "WIF-Roundtrip komprimiert")
    wif_u = privkey_to_wif(priv, compressed=False)
    rep.ok("WIF beginnt mit '5' (unkomprimiert)", wif_u[0] == "5")
    rep.eq(wif_to_privkey(wif_u), priv, "WIF-Roundtrip unkomprimiert")

    # 7) Fremder Key verifiziert nicht
    other = compress(point_mul(priv + 1))
    rep.ok("Fremder Pubkey wird abgelehnt", not verify(other, msg, sig))


if __name__ == "__main__":
    from report import Report, bootstrap
    bootstrap()
    rep = Report()
    run(rep)
    raise SystemExit(0 if rep.summary() else 1)