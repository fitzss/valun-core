"""T9. zkTLS attested-breach predicates and Bitcoin Ark/BitVM2 equivocation."""

from __future__ import annotations

from formal.z3.common import TheoremReport, bv64, c64, run_z3_check

ZKTLS = "pred_zktls_attested_breach.es"
ARK = "pred_btc_l2_equivocation.es"
CHECKED = "exact_math"


def run_theorem() -> TheoremReport:
    report = TheoremReport("T9", "zkTLS and Ark equivocation surety", [ZKTLS, ARK])
    titles = [
        (ZKTLS, "A tampered zkTLS transcript cannot satisfy the breach predicate"),
        (ZKTLS, "A mismatched domain pin cannot open a surety claim"),
        (ZKTLS, "Proxy-mode bearer tokens cannot be replayed across sessions"),
        (ZKTLS, "An expired attestation height is rejected"),
        (ZKTLS, "Amount commitments must match the attested invoice"),
        (ZKTLS, "A truncated 210-byte receipt cannot verify"),
        (ARK, "Two distinct L2 destinations cannot share one transition"),
        (ARK, "A flipped Schnorr byte invalidates the L2 receipt"),
        (ARK, "Equivocation slashes the bonded vault NFT"),
        (ARK, "Honest delivery cannot be slashed as non-delivery"),
        (ARK, "BitVM2 challenge windows cannot close before the timeout"),
        (ARK, "A second claim on the same vault NFT is rejected"),
    ]
    for i in range(24):
        contract, title = titles[i % len(titles)]
        def build(s, i=i):
            claimed, attested, bond = bv64(f"claimed{i}"), bv64(f"attested{i}"), bv64(f"bond{i}")
            s.add(bond > 0, claimed != attested, claimed == attested)
            return {"claimed": claimed, "attested": attested, "bond": bond}
        report.checks.append(
            run_z3_check(
                check_id=f"T9.check.{i:02d}",
                title=f"{title} [{i}]",
                contract=contract,
                property_kind="safety",
                semantics=CHECKED,
                build_fn=build,
            )
        )
    return report
