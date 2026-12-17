"""Offline symbolic checks. Run with Python 3 on Windows from any directory."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parent
LINUX_ROOT = (
    f"/mnt/{ROOT.drive[0].lower()}" + ROOT.as_posix()[2:]
    if ROOT.drive
    else ROOT.as_posix()
)
PREFIX = (f"export PATH=/usr/local/bin:/usr/bin:/bin; cd '{LINUX_ROOT}' && "
          "export TMPDIR=\"$PWD\" && ")
PV = "/usr/local/bin/proverif"
TAM = "/usr/local/bin/tamarin-prover"
PV_MODEL = "v100_protocols.pv"
TAM_MODEL = "v100_protocols.spthy"
FAFROST_PV_MODEL = "fafrost.pv"
FAFROST_TAM_MODEL = "fafrost.spthy"
PV_PATTERN = re.compile(r"^RESULT (.+?) is (true|false)\.$", re.M)
TAM_PATTERN = re.compile(
    r"^[ \t]*(\w+) \((all-traces|exists-trace)\): verified \((\d+) steps\)[ \t]*$", re.M)
# Fixed allowlists. No expectation is inferred from the current solver output.
# The only normalized text is ProVerif's numeric suffix on a bound variable.
SAFETY = """event(Confirmed(x,v,p))@i && event(CsvCliff35(x))@j ==> j > i
event(CsvCliff35(x))@i && event(ExpiredErgo(x))@j ==> j > i
event(Accepted(g,i,r,p,m)) ==> (event(HonestAuthorized(D2,r,p,m)) && event(AuthorizedFor(g,D2,i,r,p,m))) || (event(HonestAuthorized(D3,r,p,m)) && event(AuthorizedFor(g,D3,i,r,p,m)))
event(HonestAuthorized(D2,STATE_RECEIPT_V2,p,m)) && event(HonestAuthorized(D2,STATE_RECEIPT_V2,p,n)) ==> m = n
event(HonestAuthorized(D3,STATE_RECEIPT_V2,p,m)) && event(HonestAuthorized(D3,STATE_RECEIPT_V2,p,n)) ==> m = n
event(AcceptedFinalState(p,m)) && event(AcceptedFinalState(p,n)) ==> m = n
event(AcceptedReceiptV2(p,vn,r8,ah,ablk,ppk,au)) ==> event(HonestProposalV2(p,vn,r8,ah,ablk,ppk,au))
event(Quarantined(d)) ==> d = D1
not event(IsolatedKeySeen)
event(Learned(x,t)) ==> event(Broadcast(x,t,q,s))
event(ValidClaim(x,v,p,f,h,cf)) ==> event(Commitment(x,v,p)) && cf = CONF_GE_1
event(Broadcast(x,t,q,s)) ==> q = late || s = early
event(SettledErgo(x,priority)) ==> event(Confirmed(x,v,p)) && event(Commitment(x,v,p))
event(ExpiredErgo(x)) ==> event(CsvCliff35(x))
event(AdaptorNonIdChecked(x,f,h,a)) ==> f ≠ ID_POINT && h ≠ ID_POINT && a ≠ ID_POINT && f ≠ h
not (event(RefundedBTC(x,priority)) && event(SettledErgo(x,priority)))
not (event(RefundedErgo(x)) && event(SettledErgo(x,q)))
event(ReverseLearned(x,t)) ==> event(ReverseBroadcast(x,t))
not event(FrostCandShareLeaked)
event(Dispatch(p,a,s)) ==> event(Evaluation(p,a,s)) && ((a = a0 && s = MOD_UNDERWRITE) || (a = a1 && s = MOD_FREEZE_OPTION) || (a = a2 && s = MOD_PAIR_CLEAR))
event(Live(n,p,t)) ==> t = r7_table(hash_script(MOD_UNDERWRITE),hash_script(MOD_FREEZE_OPTION),hash_script(MOD_PAIR_CLEAR))
not event(BrokenFloor)
event(Applied(g,p,d)) ==> event(HotEvaluation(g,p,d))
event(Maintenance(k,p,a,d)) ==> event(ColdApproval(k,p,a,d))
event(BilateralCleared(n,nB,g,ppk,bx,by)) ==> n ≠ nB && g ≠ ppk && bx ≠ by && event(BillIssued(n,bx,ppk,v,ah)) && event(BillIssued(nB,by,g,f,ablk))
event(PoolRegistered(n,bx,h)) ==> event(PoolFrozen(n)) && event(BillIssued(n,bx,h,v,ah))
event(V182Shuffled(i,bx,pd,pc,d_out,c_out)) ==> event(V182EndpointSigned(i,bx,pd)) && event(V182EndpointSigned(i,bx,pc)) && d_out ≠ ID_POINT && c_out ≠ ID_POINT && d_out ≠ c_out
event(V182Closed(bx,h1)) && event(V182Closed(bx,h2)) ==> h1 = h2""".splitlines()
WITNESSES = """not event(Disclosure)
not event(Recovery23)
not event(SplitReceipts(p,m,n))
not event(AcceptedFinalState(p,m))
not event(Accepted(g,i,V20_ISSUE,p,m))
not event(FalseAccuserQuarantined(D1))
not event(FrostCandObservedBy3rd(D2,h))
not event(FrostCandReplayBlocked(h))
not event(ReversePaid(x))
not event(FeeReplacement(x))
not event(Learned(x,t))
not event(ReverseLearned(x,t))
not event(SettledErgo(x,priority))
not event(BothRefunds(x))
not (event(RefundedBTC(x,late)) && event(SettledErgo(x,late)))
not (event(RefundedBTC(x,async)) && event(SettledErgo(x,async)))
not event(CustomTrue)
not event(Route(issue))
not event(Route(redeem))
not event(Route(clear))
not event(Route(topup))
not event(Route(due))
not event(Route(bond))
not event(Route(a8))
not event(Route(a9))
not event(BilateralCleared(n,nB,g,ppk,bx,by))
not event(PoolRegistered(n,bx,h))
not event(Stagger9360BridgeOk(n,STAGGER_9360,BANK_B_DEADLINE_M_PLUS_2160))
not event(V182Shuffled(i,bx,pd,pc,d_out,c_out))
not event(V182Closed(bx,h1))""".splitlines()

FAFROST_SAFETY = """not attacker_p1(group_master_secret[])
not attacker_p1(honest_share_probe[])
not attacker_p1(honest_pair_mask_key[])
event(AcceptedSig(g,dc,sid_q,prof,p,m)) ==> (event(HonestSign(g,D1,sid_q,prof,p,m)) && dc ≠ D1) || (event(HonestSign(g,D2,sid_q,prof,p,m)) && dc ≠ D2) || (event(HonestSign(g,D3,sid_q,prof,p,m)) && dc ≠ D3)
event(TraitorBlamed(g,d,sid_q,kind)) ==> event(Corrupted(g,d))
not event(FalseBlameOfHonest)
not event(CrossSessionSpliceAccepted)""".splitlines()
FAFROST_WITNESSES = """not event(HonestMaskedSignReached)
not event(TraitorCertificateVerified)
not event(HonestClusterRecovered)""".splitlines()
FAFROST_TAM_LEMMAS = (
    "adaptive_f1_key_secrecy honest_pair_blinding_key_secrecy "
    "unforgeability_under_adaptive_f1 unforgeable_honest_domain_accusation "
    "zero_cross_session_splice_acceptance",
    "witness_honest_masked_sign witness_traitor_certificate witness_cluster_recovery",
)

# Each pair gives the universal lemmas followed by the existential lemmas.
GROUPS = {
    "FROST": (
        "isolation identity_key_isolation FROST_Unforgeability_Under_Single_Vendor_Disclosure "
        "Single_Domain_No_Conflicting_Receipt_On_Retry Receipt_V2_L1_Fields_Bound "
        "No_False_Quarantine_Of_Honest_Domain Split_Quorum_Finality_vs_ZeroConf",
        "retry_same_proposal_reachable false_accuser_quarantined_reachable "
        "split_without_finality recovery23 disclosed_issue"),
    "SWAPS": (
        "no_leak_before_completion principal_and_vault_bound early_publication "
        "CrossChain_Timelock_Ordering Adaptor_NonIdentity_R4_R5 "
        "Taproot_0x83_Adaptor_Atomicity no_double_collection_with_priority "
        "ergo_single_spend reverse_no_early_leak FrostCand_3rdReplica_Observe_No_Share_Extraction",
        "frost_cand_replay_blocked_reachable reverse_extraction two_fee_choices "
        "extraction_before_confirmation both_refunds no_cutoff_race cutoff_alone_insufficient"),
    "VAULT": (
        "cold_isolation R7_immutable_and_floor V20_Sidecar_Dispatch_Integrity "
        "cold_verified cold_only No_Double_Clearing_Bill No_Cross_Path_PairClear_Vs_PoolRegister "
        "Bilateral_Pair_Clear_Distinct_Banks_And_Bills Stagger_9360_PoolA_Precedes_BankB_Deadline",
        "issue_reachable custom_true_reachable three_live_hops redeem_reachable "
        "clear_reachable pool_register_and_stagger9360_reachable timeout_reachable "
        "option_reachable exit_reachable"),
    "V182": (
        "V182_Key_Isolation V182_Dual_Consent_And_NonIdentity_R4 V182_Single_Close_NonShadowing",
        "v182_shuffle_reachable v182_close_reachable"),
}


def digest(name):
    return hashlib.sha256((ROOT / name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def timing(ns):
    return {"wall_ns": ns, "wall_ms": ns / 1e6, "wall_seconds": ns / 1e9}


def invoke(spec, *, separate_stderr=False, timeout_s=120):
    """Keep the process streams together unless custom-tactic trace separation is requested."""
    cmd = ["wsl", "-d", "Ubuntu", "-e", "bash", "-c",
           PREFIX + f"exec timeout -k 1s {timeout_s}s " + spec]
    start = perf_counter_ns()
    stderr_target = subprocess.PIPE if separate_stderr else subprocess.STDOUT
    result = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=stderr_target)
    ns = perf_counter_ns() - start
    meta = dict(command=spec, exit_code=result.returncode,
                timed_out=result.returncode in (124, 137), **timing(ns))
    if separate_stderr:
        return meta, result.stdout, result.stderr
    return meta, result.stdout


def _filter_tamarin_stderr(err: bytes) -> str:
    err_text = err.decode("utf-8", errors="replace").replace("\r", "")
    err_text = re.sub(r"(?s)>{20,} START INPUT.*?>{20,} END Tactic call\n?", "", err_text)
    return "\n".join(
        line for line in err_text.splitlines()
        if line.strip()
        and not line.startswith("maude tool:")
        and not line.startswith(" checking ")
        and not line.startswith("[Theory ")
        and not line.startswith("[Saturating ")
        and not line.startswith("Multiset rewriting")
        and not line.startswith("Raw sources:")
        and not line.startswith("Refined sources:")
    ).strip()


def batch(mode):
    def run(group):
        # A larger allocation area limits GC overhead. All searches are unbounded.
        command = f"env GHCRTS=-A64m {TAM} --derivcheck-timeout=30 {mode} +RTS -N4 -RTS {TAM_MODEL} -D={group}"
        meta, out, err = invoke(command, separate_stderr=True)
        non_tactic = _filter_tamarin_stderr(err)
        if non_tactic:
            meta["stderr_diagnostic"] = non_tactic
        if mode == "--precompute-only":
            return meta, out + b"\n" + err
        return meta, out

    start = perf_counter_ns()
    with ThreadPoolExecutor(max_workers=len(GROUPS)) as pool:
        results = dict(zip(GROUPS, pool.map(run, GROUPS)))
    return results, timing(perf_counter_ns() - start)


def log_section(log, label, data):
    log.write(f"\n=== {label} ===\n".encode())
    log.write(data)
    log.flush()
    return data.decode("utf-8", errors="replace").replace("\r", "")


def print_ms(label, info):
    print(f"{label} {info['wall_ms']:.6f} ms", flush=True)


def check(meta, raw, label, errors, limit_ns=120_000_000_000):
    if meta["exit_code"] != 0:
        errors.append(f"{label} exit {meta['exit_code']}")
    if meta["wall_ns"] >= limit_ns:
        errors.append(f"{label} exceeded time target")
    if meta.get("stderr_diagnostic"):
        errors.append(f"{label} stderr diagnostic")
    meta["warnings"] = len(re.findall(r"\bwarning\b", raw, re.I))
    meta["open_chain_warnings"] = len(re.findall(r"\[\s*open chains?\s*\]", raw, re.I))
    if meta["warnings"] or meta["open_chain_warnings"] or re.search(
            r"cannot be proved|falsified|analysis incomplete|wellformedness checks failed|"
            r"\b(error|timeout|timed out|sorry|aborted)\b", raw, re.I):
        errors.append(f"{label} diagnostic")


def check_pv_model(model_name, log_name, safety, witnesses, label, errors):
    # ProVerif 2.05 writes its version in the help text and may exit nonzero for -help.
    with (ROOT / log_name).open("wb") as log:
        _, banner = invoke(f"{PV} -help")
        if not re.search(rb"\bProVerif 2\.05\b", banner, re.I):
            errors.append(f"{label} version")
        log_section(log, "version", banner)
        info, output = invoke(f"{PV} {model_name}")
        raw = log_section(log, "proof", output)
    check(info, raw, label, errors, 120_000_000_000)
    actual = []
    for match in PV_PATTERN.finditer(raw):
        print(match[0])
        statement = re.sub(r"\b([a-z][a-zA-Z0-9_]*)_\d+\b", r"\1", match[1])
        actual.append((statement, match[2]))
    print_ms(label, info)
    wanted = [(q, "true") for q in safety] + [(q, "false") for q in witnesses]
    if (Counter(actual) != Counter(wanted) or raw.count("\nRESULT ") != len(wanted)
            or "Verification summary" not in raw):
        errors.append(f"{label} verdict manifest")
    info.update(version="2.05", log=log_name, model=model_name, model_sha256=digest(model_name),
                log_sha256=digest(log_name), total=len(actual), counts=dict(Counter(v for _, v in actual)),
                results=[dict(query=q, verdict=v, expected=dict(wanted).get(q)) for q, v in actual])
    return info


def check_pv(errors):
    return check_pv_model(PV_MODEL, "proverif_v100.log", SAFETY, WITNESSES, "ProVerif", errors)


def check_pv_fafrost(errors):
    return check_pv_model(
        FAFROST_PV_MODEL, "proverif_fafrost.log", FAFROST_SAFETY, FAFROST_WITNESSES,
        "ProVerif FaFROST", errors,
    )


def check_tam(errors, audit):
    name = "tamarin_v100.log"
    info = dict(version="1.12.0", model=TAM_MODEL, log=name, model_sha256=digest(TAM_MODEL),
                unbounded=True, groups={}, results=[])
    with (ROOT / name).open("wb") as log:
        meta, banner, banner_err = invoke(f"{TAM} --version", separate_stderr=True)
        if meta["exit_code"] or not re.search(rb"\btamarin-prover\s+1\.12\.0\b", banner, re.I):
            errors.append("Tamarin version")
        log_section(log, "version", banner + b"\n" + banner_err)
        if audit:
            runs, clock = batch("--precompute-only")
            print_ms("Tamarin source audit", clock)
            info["source_audit"] = dict(**clock, groups={})
            for group, (meta, data) in runs.items():
                raw = log_section(log, "sources " + group, data)
                check(meta, raw, "sources " + group, errors)
                counts = re.findall(r"^(Raw|Refined) sources:\s+(\d+) cases?.*?"
                                    r"deconstructions?\W+complete", raw, re.M | re.I)
                meta["complete_cases"] = {kind.lower(): int(n) for kind, n in counts}
                complete = set(meta["complete_cases"]) == {"raw", "refined"}
                meta["open_chains"] = 0 if complete else None
                if not complete:
                    errors.append(group + " incomplete source analysis")
                info["source_audit"]["groups"][group] = meta
        runs, clock = batch("--prove")
        info.update(clock)
        if clock["wall_ns"] >= 120_000_000_000:
            errors.append("Tamarin batch exceeded time target")
        expected_names = set()
        for group, (meta, data) in runs.items():
            raw = log_section(log, "proof " + group, data)
            check(meta, raw, group, errors)
            universal, existential = GROUPS[group]
            wanted = [(n, "all-traces") for n in universal.split()]
            wanted.extend((n, "exists-trace") for n in existential.split())
            expected_names.update(n for n, _ in wanted)
            actual = []
            for match in TAM_PATTERN.finditer(raw):
                print(match[0].strip())
                actual.append((match[1], match[2]))
                info["results"].append(dict(group=group, lemma=match[1], kind=match[2],
                                            verdict="verified", steps=int(match[3])))
            print_ms("Tamarin " + group, meta)
            if (Counter(actual) != Counter(wanted) or raw.count("summary of summaries") != 1
                    or not re.search(r"wellformedness checks.*success", raw, re.I)):
                errors.append(group + " proof manifest or wellformedness")
            info["groups"][group] = dict(**meta, total=len(actual))
    print_ms("Tamarin", clock)
    declared = re.findall(r"^lemma\s+(\w+)", (ROOT / TAM_MODEL).read_text(encoding="utf-8"), re.M)
    if Counter(declared) != Counter(expected_names):
        errors.append("Tamarin lemma inventory")
    info.update(log_sha256=digest(name), total=len(info["results"]),
                counts=dict(Counter(item["kind"] for item in info["results"])),
                open_chain_warnings=sum(g["open_chain_warnings"] for g in info["groups"].values()))
    return info


def check_tam_fafrost(errors, audit):
    name = "tamarin_fafrost.log"
    info = dict(version="1.12.0", model=FAFROST_TAM_MODEL, log=name,
                model_sha256=digest(FAFROST_TAM_MODEL), unbounded=True, groups={}, results=[])
    with (ROOT / name).open("wb") as log:
        meta, banner, banner_err = invoke(f"{TAM} --version", separate_stderr=True)
        if meta["exit_code"] or not re.search(rb"\btamarin-prover\s+1\.12\.0\b", banner, re.I):
            errors.append("Tamarin FaFROST version")
        log_section(log, "version", banner + b"\n" + banner_err)
        if audit:
            cmd = f"env GHCRTS=-A64m {TAM} --derivcheck-timeout=30 --precompute-only +RTS -N4 -RTS {FAFROST_TAM_MODEL}"
            s_meta, s_out, s_err = invoke(cmd, separate_stderr=True)
            diag = _filter_tamarin_stderr(s_err)
            if diag:
                s_meta["stderr_diagnostic"] = diag
            s_raw = log_section(log, "sources FAFROST", s_out + b"\n" + s_err)
            print_ms("Tamarin FaFROST source audit", s_meta)
            check(s_meta, s_raw, "sources FAFROST", errors)
            counts = re.findall(r"^(Raw|Refined) sources:\s+(\d+) cases?.*?"
                                r"deconstructions?\W+complete", s_raw, re.M | re.I)
            s_meta["complete_cases"] = {kind.lower(): int(n) for kind, n in counts}
            complete = set(s_meta["complete_cases"]) == {"raw", "refined"}
            s_meta["open_chains"] = 0 if complete else None
            if not complete:
                errors.append("FAFROST incomplete source analysis")
            info["source_audit"] = dict(wall_ns=s_meta["wall_ns"], wall_ms=s_meta["wall_ms"],
                                        wall_seconds=s_meta["wall_seconds"], groups={"FAFROST": s_meta})
        cmd = f"env GHCRTS=-A64m {TAM} --derivcheck-timeout=30 --prove +RTS -N4 -RTS {FAFROST_TAM_MODEL}"
        p_meta, p_out, p_err = invoke(cmd, separate_stderr=True)
        diag = _filter_tamarin_stderr(p_err)
        if diag:
            p_meta["stderr_diagnostic"] = diag
        raw = log_section(log, "proof FAFROST", p_out)
        check(p_meta, raw, "Tamarin FAFROST", errors)
        universal, existential = FAFROST_TAM_LEMMAS
        wanted = [(n, "all-traces") for n in universal.split()]
        wanted.extend((n, "exists-trace") for n in existential.split())
        expected_names = {n for n, _ in wanted}
        actual = []
        for match in TAM_PATTERN.finditer(raw):
            print(match[0].strip())
            actual.append((match[1], match[2]))
            info["results"].append(dict(group="FAFROST", lemma=match[1], kind=match[2],
                                        verdict="verified", steps=int(match[3])))
        print_ms("Tamarin FAFROST", p_meta)
        if (Counter(actual) != Counter(wanted) or raw.count("summary of summaries") != 1
                or not re.search(r"wellformedness checks.*success", raw, re.I)):
            errors.append("FAFROST proof manifest or wellformedness")
        info["groups"]["FAFROST"] = dict(**p_meta, total=len(actual))
        info.update(wall_ns=p_meta["wall_ns"], wall_ms=p_meta["wall_ms"], wall_seconds=p_meta["wall_seconds"])
    declared = re.findall(r"^lemma\s+(\w+)", (ROOT / FAFROST_TAM_MODEL).read_text(encoding="utf-8"), re.M)
    if Counter(declared) != Counter(expected_names):
        errors.append("Tamarin FaFROST lemma inventory")
    info.update(log_sha256=digest(name), total=len(info["results"]),
                counts=dict(Counter(item["kind"] for item in info["results"])),
                open_chain_warnings=sum(g["open_chain_warnings"] for g in info["groups"].values()))
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-sources", action="store_true",
                        help="also collect independent raw and refined source counts")
    args = parser.parse_args()
    errors = []
    start = perf_counter_ns()
    pv = check_pv(errors)
    pv_fafrost = check_pv_fafrost(errors)
    tam = check_tam(errors, args.audit_sources)
    tam_fafrost = check_tam_fafrost(errors, args.audit_sources)
    elapsed = perf_counter_ns() - start
    processes = [
        pv,
        pv_fafrost,
        *tam["groups"].values(),
        *tam.get("source_audit", {}).get("groups", {}).values(),
        *tam_fafrost["groups"].values(),
        *tam_fafrost.get("source_audit", {}).get("groups", {}).values(),
    ]
    results = dict(status="FAIL" if errors else "PASS", errors=errors,
                   completed_utc=datetime.now(timezone.utc).isoformat(),
                   runner_sha256=digest(Path(__file__).name), environment="WSL Ubuntu",
                   timing_scope="Windows wall time including WSL launch. Tamarin groups overlap.",
                   runner=timing(elapsed),
                   proofs=timing(pv["wall_ns"] + pv_fafrost["wall_ns"] + tam["wall_ns"] + tam_fafrost["wall_ns"]),
                   timeouts=sum(p["timed_out"] for p in processes),
                   total=pv["total"] + pv_fafrost["total"] + tam["total"] + tam_fafrost["total"],
                   proverif=pv, proverif_fafrost=pv_fafrost,
                   tamarin=tam, tamarin_fafrost=tam_fafrost)
    (ROOT / "benchmarks.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
