"""Offline V18 covenant verification against the unmodified Ergo 6.0.8 jar.

Run from a checkout containing ca85eb7. The node binds only to loopback, with
VALUN_ERGO_API_PORT and VALUN_ERGO_P2P_PORT defaulting to 19160 and 19161.
For fully offline builds, point VALUN_SCALA_DIR at the three pinned Scala 2.12.20
compiler jars named below. Otherwise only the compiler dependencies are downloaded.

The original 31-case receipt remains separate from scaling and hardening cases.
V18Signed.scala signs synthetic transactions, verifies every proof after a wire
round trip and runs the node's stateless and stateful checks. Only metrics leave
the test driver. No wallet, private network state or transaction submission.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from contracts._escape_hatch_vm import cand, dlog, replay_recovery_suite, run_recovery_suite
from contracts._vm_proof_helpers import (
    assert_fixture_balanced,
    assert_sigma_prop_exact,
    count_cor_nodes,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
)
from valun_core.schnorr import KeyPair, N, _point_add, _point_mul, decode_point, encode_point
from valun_core.zk_privacy import H_POINT, NUMS_H_HEX, pedersen_commit, verify_nums_h
from valun_core.zk_range_and_clearing import fast_pedersen_commit

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PROOFS_OUT = CONTRACTS_DIR / "V18_CYCLE_NETTING_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = int(os.getenv("VALUN_ERGO_API_PORT", "19160"))
P2P_PORT = int(os.getenv("VALUN_ERGO_P2P_PORT", "19161"))
API_KEY = "valun-v18-cycle-netting-vm"
V18_RANGE_BITS = 64
V18_UNIT_SCALE = 1


def http_json(method: str, path: str, payload: dict | None = None, timeout: float = 30.0) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw
    except (urllib.error.URLError, OSError) as exc:
        return 0, str(exc)


def sigma_kind(val: dict) -> str:
    if "condition" in val:
        return f"TrivialProp({val['condition']})"
    cors = count_cor_nodes(val)
    if "op" in val:
        op_map = {150: "CAND", -106: "CAND", 151: "COR", -105: "COR", -51: "ProveDlog", 205: "ProveDlog"}
        name = op_map.get(val["op"], str(val["op"]))
        if name == "ProveDlog" and "h" in val:
            return f"ProveDlog({val['h'][:12]}...)"
        return f"{name}(args={len(val.get('args', []))}, cors={cors})"
    if "h" in val:
        return f"ProveDlog({val['h'][:12]}...)"
    return str(val)[:60]


def build_range64_bits(
    value: int, blinding_r: int, witnesses: list[int] | None = None, width: int = 1,
) -> list[bytes]:
    """Synthetic VM fixtures only. Retain the digit witnesses for the actual Sigma prover."""
    if not 0 <= value < 2**64:
        raise ValueError("out of range")
    count = (64 + width - 1) // width
    masks = []
    acc = 0
    for i in range(count - 1):
        mask = int.from_bytes(blake2b256(f"fixture:{width}:{blinding_r}:{i}".encode()), "big") % (N - 1) + 1
        masks.append(mask)
        acc = ((acc << width) + mask) % N
    masks.append((blinding_r - (acc << width)) % N)
    if witnesses is not None:
        witnesses.extend(masks)
    return [
        fast_pedersen_commit((value >> (width * (count - i - 1))) % (1 << width), mask)[0]
        for i, mask in enumerate(masks)
    ]


def signed_request(fx: dict, tree: str | None = None, *, legacy: bool = False) -> dict:
    # The jar's empty state has an upcoming block at height 1. Use fresh synthetic
    # box IDs at that height, keeping all registers, amounts and scripts unchanged.
    def at_genesis(b):
        script = tree if tree and b["ergoTree"] == fx["in_boxes"][0]["ergoTree"] else b["ergoTree"]
        return make_ergo_box(value=b["value"], ergo_tree_hex=script, creation_height=1,
                             assets=b["assets"], registers=b["additionalRegisters"],
                             tx_id_hex=b["transactionId"], index=b["index"])

    leader = dict(fx["leader_ext"])
    if legacy:
        # Historical tree shifts by one. Its binary masks depend only on r_delta.
        leader["4"] = sigma_coll_group_element(build_range64_bits(fx["delta"] - 1, fx["r_delta"]))
    else:
        del leader["3"]
    ctx = make_ergo_like_context(height=1, boxes_to_spend=list(map(at_genesis, fx["inputs"])),
                                 outputs=list(map(at_genesis, fx["outputs"])), extension=leader)
    ctx["preHeader"]["version"] = 4
    ctx["scriptVersion"] = 3
    for inp, ext in zip(ctx["spendingTransaction"]["inputs"], [leader, *fx["follower_exts"], {}], strict=True):
        inp["spendingProof"]["extension"] = dict(ext)
    assert_fixture_balanced(ctx)
    return {"context": ctx, "keys": [[format(x, "x") for x in row] for row in fx["keys"]],
            "creditors": [] if legacy else fx["creditors"]}


@contextmanager
def offline_node():
    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-v18-vm-", dir=ROOT) as tmp:
        tp = pathlib.Path(tmp)
        (tp / "data").mkdir(parents=True, exist_ok=True)
        conf_path = tp / "offline.conf"
        conf_path.write_text(
            f"""
ergo {{
  directory = "{(tp / 'data').as_posix()}"
  node {{
    mining = false
    offlineGeneration = true
    useExternalMiner = false
  }}
}}
scorex {{
  network {{
    bindAddress = "127.0.0.1:{P2P_PORT}"
    knownPeers = []
    upnpEnabled = false
    maxConnections = 0
  }}
  restApi {{
    bindAddress = "127.0.0.1:{API_PORT}"
    apiKeyHash = "{api_key_hash}"
  }}
}}
""".strip(),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(ERGO_JAR), "--mainnet", "-c", str(conf_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=tp,
        )
        try:
            ready = False
            deadline = time.monotonic() + 45.0
            node_version = ""
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    print(f"ERGO_NODE_EXITED_EARLY code={proc.returncode}", file=sys.stderr)
                    raise RuntimeError("offline node unavailable")
                st, info = http_json("GET", "/info", timeout=3.0)
                if st == 200 and isinstance(info, dict):
                    node_version = str(info.get("appVersion") or "").strip()
                    if node_version != "6.0.8":
                        print(f"ERROR: expected Ergo appVersion 6.0.8, got {node_version!r}", file=sys.stderr)
                        raise RuntimeError("offline node unavailable")
                    ready = True
                    break
                time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo 6.0.8 offline VM did not boot", file=sys.stderr)
                raise RuntimeError("offline node unavailable")

            yield node_version, tp
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()


def compile_script(src: str, version: int = 1) -> dict:
    status, address = http_json("POST", "/script/p2sAddress", {"source": src, "treeVersion": version})
    if status != 200:
        raise ValueError(str(address)[:800])
    status, res = http_json("GET", "/script/addressToTree/" + address["address"])
    if status != 200:
        raise ValueError(str(res)[:800])
    tree = bytes.fromhex(res["tree"])
    assert tree[0] & 7 == version
    return {
        "source_sha256": hashlib.sha256(src.encode()).hexdigest(),
        "p2s_address": address["address"],
        "ergo_tree_hex": tree.hex(),
        "ergo_tree_bytes": len(tree),
        "ergo_tree_blake2b256": blake2b256(tree).hex(),
    }


# The Scala tools compile only the small test driver. Only the supplied node
# jar and the freshly compiled driver classes are on its runtime classpath.
SCALA_21220 = {
    "scala-compiler": "c88676d75c69721b717ea6c441ece04fff262abab9d210a2936abc2be3731fa2",
    "scala-library": "4d8a8f984cce31a329a24f10b0bf336f042cb62aeb435290a1b20243154cfccb",
    "scala-reflect": "5f1914cdc7a70580ea6038d929ebb25736ecf2234f677e2d47f8a4b2bc81e1fb",
}


def sign_and_verify(tp, requests):
    tools = pathlib.Path(os.getenv("VALUN_SCALA_DIR", str(tp))).resolve()
    jars = []
    for name, digest in SCALA_21220.items():
        path = tools / (name + ".jar")
        if "VALUN_SCALA_DIR" not in os.environ:
            url = f"https://repo.maven.apache.org/maven2/org/scala-lang/{name}/2.12.20/{name}-2.12.20.jar"
            with urllib.request.urlopen(url, timeout=60) as response:
                path.write_bytes(response.read())
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"unexpected Scala 2.12.20 compiler dependency: {path}")
        jars.append(str(path))
    classes = tp / "driver"
    classes.mkdir()
    subprocess.run(
        ["java", "-cp", os.pathsep.join(jars), "scala.tools.nsc.Main", "-classpath",
         os.pathsep.join([jars[1], str(ERGO_JAR)]), "-d", str(classes), str(CONTRACTS_DIR / "V18Signed.scala")],
        check=True, cwd=tp, timeout=90,
    )
    result = subprocess.run(
        ["java", "-Xmx1G", "-cp", os.pathsep.join([str(classes), str(ERGO_JAR)]), "V18Signed"],
        input="".join(json.dumps(req) + "\n" for req in requests.values()),
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tp, timeout=300,
    )
    if result.returncode:
        raise RuntimeError("\n".join(line[:250] for line in result.stderr.splitlines()[:18]))
    lines = result.stdout.splitlines()
    codes, = [json.loads(line[6:]) for line in lines if line.startswith("CODES ")]
    rows = [json.loads(line[4:]) for line in lines if line.startswith("V18 ")]
    return codes, dict(zip(requests, rows, strict=True))


def radix_source(source: str, width: int) -> str:
    """Change only the shared Range64 helper. Radix 8 has a binary high digit."""
    n = (64 + width - 1) // width
    scaled = "a"
    for _ in range(width):
        scaled = f"{scaled}.multiply({scaled})"
    source = source.replace("proof.size == 64", f"proof.size == {n}")
    source = source.replace("proof.slice(1, 64)", f"proof.slice(1, {n})")
    source = source.replace("a.multiply(a).multiply(p)", scaled + ".multiply(p)")
    if width == 3:
        source = source.replace(
            "proof.fold(sigmaProp(true)",
            "proof.slice(1, 22).fold(proveDlog(proof(0)) || proveDlog(proof(0).multiply(negH))",
        )
    branches = " || ".join("proveDlog(p" + ".multiply(negH)" * d + ")" for d in range(2**width))
    return source.replace("proveDlog(p) || proveDlog(p.multiply(negH))", branches)


def fold_variants(source):
    i = source.index("      val recon = proof.slice")
    j = source.index("    } else sigmaProp(false)\n  }", i)
    fused = source[:i] + """      val top = proof(0)
      val first = proveDlog(top) || proveDlog(top.multiply(negH))
      val state = proof.slice(1, 64).fold((top, first), { (s: (GroupElement, SigmaProp), p: GroupElement) =>
        (s._1.multiply(s._1).multiply(p), s._2 && (proveDlog(p) || proveDlog(p.multiply(negH))))
      })
      if (state._1 == target) state._2 else sigmaProp(false)
""" + source[j:]
    constants = source.replace("== 64", "== digitCount").replace("slice(1, 64)", "slice(1, digitCount)")
    constants = constants.replace("  val negH ", "  val digitCount = 64\n  val negH ")
    return {"fused": fused, "constants": constants}


def baseline_source(name: str) -> str:
    return subprocess.check_output(
        ["git", "show", f"ca85eb735be7fcf8360fa751dbbf2fe38c77bc35:contracts/{name}"], cwd=ROOT
    ).decode("utf-8")


def benchmark(tp, source, build, parties, fx4, fx8, fx3, inflated, scaled):
    base = baseline_source("v18_zk_cycle_netting.es")
    unsigned = source.replace("k >= 3 && k <= 16",
                              "k.toBigInt.toUnsigned >= 3.toBigInt.toUnsigned && k.toBigInt.toUnsigned <= 16.toBigInt.toUnsigned")
    scripts = {"baseline": base, "binary": source, "base4": radix_source(source, 2),
               "base8": radix_source(source, 3), "unsigned_k": unsigned}
    scripts.update(fold_variants(source))
    requests = {}
    profiles = {}

    def add(label, variant, version, fixture, *, fits=True):
        meta = compile_script(scripts[variant], version)
        requests[label] = signed_request(fixture, meta["ergo_tree_hex"], legacy=(variant == "baseline"))
        profiles[label] = {
            "tree_version": version, "tree_bytes": meta["ergo_tree_bytes"],
            "tree_blake2b256": meta["ergo_tree_blake2b256"],
            "k": fixture["k"], "surviving": sum(b is not None for b in fixture["out_bits"]),
            "fits_policy": fits,
        }

    for variant in ("baseline", "binary"):
        for version in (1, 3):
            for fx in (fx4, fx8):
                add(f"{variant}_v{version}_k{fx['k']}", variant, version, fx)
    for width in (2, 3):
        fx = build(tag="fx4-10m-mixed", parties=parties[:4], width=width,
                   amounts=[260_000_000, 250_000_000, 245_000_000, 245_000_000], delta=245_000_000)
        for version in (1, 3):
            add(f"base{1 << width}_v{version}_k4", f"base{1 << width}", version, fx)
    add("unsigned_k_v3_k4", "unsigned_k", 3, fx4)
    for variant in ("constants", "fused"):
        for version in (1, 3):
            add(f"{variant}_v{version}_k4", variant, version, fx4)

    # The historical K=9 over-limit case still runs against its own original covenant.
    legacy = build(tag="fx9-over-max", parties=[KeyPair.from_seed(f"v18-over9-party-{i}".encode()) for i in range(9)],
                   amounts=[500_000] * 9, delta=500_000)
    ctx = signed_request(legacy, compile_script(base)["ergo_tree_hex"], legacy=True)["context"]
    st, resp = http_json("POST", "/script/executeWithContext", {
        "script": base, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx,
    })
    assert st == 200 and assert_sigma_prop_exact(resp["value"], expect_trivial=False)

    for (k, survivors), fx in scaled.items():
        add(f"binary_v1_k{k}_s{survivors}", "binary", 1, fx, fits=survivors <= 9)

    quad = build(tag="scale-16-8", parties=parties[:16], width=2, dual=True,
                 amounts=scaled[16, 8]["amounts"], delta=500_000)
    add("base4_v1_k16_s8", "base4", 1, quad)

    # 100000 contains a 10 pair. Replace it by 02 without changing Horner's sum.
    # The last changed commitment now needs an unknown DLog for BOTH branches.
    bad = signed_request(fx3)
    digits = fx3["out_bits"][1].copy()
    i = f"{100_000:064b}".index("10")
    for j, shift in ((i, -1), (i + 1, 2)):
        digits[j] = encode_point(_point_add(decode_point(digits[j]), _point_mul(shift % N, H_POINT)))
    ext = bad["context"]["spendingTransaction"]["inputs"][1]["spendingProof"]["extension"]
    ext["4"] = sigma_coll_group_element(digits)
    requests["balanced_digit_2"] = dict(bad, reject=1)
    requests["inflated_without_vector"] = dict(signed_request(dict(fx3, outputs=inflated)), reject=0)

    for req in requests.values():
        if "reject" in req:
            req["control"] = signed_request(fx3)["context"]

    consent_cases = {}
    for label, fixture in (("k4", fx4), ("k16", scaled[16, 8])):
        for i in range(fixture["k"]):
            name = f"consent_{label}_{i}"
            requests[name] = dict(signed_request(fixture), reject_consent=i)
            consent_cases[name] = i
    codes, rows = sign_and_verify(tp, requests)
    consent = {}
    for name, i in consent_cases.items():
        row = rows.pop(name)
        assert row == dict(input=i, unsigned_rejected=True, wrong_creditor_rejected=True, control_verified=True)
        consent[name] = row
    assert not codes["matching"]
    for label, profile in profiles.items():
        row = rows.pop(label)
        k = profile["k"]
        assert len(row["proof_bytes"]) == len(row["verified_costs"]) == len(row["reduction_costs"]) == k + 1
        assert row["stateful_cost"] >= sum(row["verified_costs"])
        assert row["stateful_cost"] < min(row["max_tx_cost"], row["max_block_cost"])
        assert row["transaction_bytes"] < row["max_block_bytes"]
        assert (row["transaction_bytes"] <= row["max_tx_bytes"]) == profile["fits_policy"]
        profile.update(row, cycle_jit=sum(row["reduction_costs"][:k]), cycle_proof_bytes=sum(row["proof_bytes"][:k]))
        print(label, profile["tree_bytes"], profile["cycle_jit"], row["transaction_bytes"], row["stateful_cost"])
    for label, failure in rows.items():
        assert failure["prover_rejected_input"] == requests[label]["reject"]
        assert failure["control_proof_rejected"]
    return {
        "baseline_commit": "ca85eb735be7fcf8360fa751dbbf2fe38c77bc35",
        "adv14_exceeds_max_k8_rejected": True,
        "input_order": "leader, K-1 followers, P2PK sponsor",
        "state": "empty upcoming block at height 1, launch parameters with block version 4",
        "profiles": profiles,
        "consent_checks": consent,
        "proof_rejections": len(rows),
        "prover_rejections": rows,
        "jar_codes": codes,
    }


def main() -> int:
    if not __debug__:
        raise RuntimeError("run verification with assertions enabled")
    with offline_node() as (version, tp):
        return run(version, tp)


def run(node_version, tp) -> int:
    assert verify_nums_h(), "NUMS generator H self-check failed"
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    v18_meta = manifest["contracts"]["v18_zk_cycle_netting.es"]
    v18_src = (CONTRACTS_DIR / "v18_zk_cycle_netting.es").read_text(encoding="utf-8")

    v18_meta.update(compile_script(v18_src))
    assert v18_meta["ergo_tree_bytes"] <= 4096
    assert v18_meta["source_sha256"] == hashlib.sha256((CONTRACTS_DIR / v18_meta["file"]).read_bytes()).hexdigest()
    v18_tree = v18_meta["ergo_tree_hex"]
    h_cur = 1_940_000
    maturity_h = h_cur + 2_000
    min_box_val = 1_500_000

    auth_token_id = blake2b256(b"valun-v18-syndicate-auth-token-id").hex()
    fake_auth_token_id = blake2b256(b"valun-v18-fake-auth-token-id").hex()

    # Deterministic stealth counterparty tags (33B compressed secp256k1 pubkeys)
    party_a = KeyPair.from_seed(b"v18-party-alpha-stealth")
    party_b = KeyPair.from_seed(b"v18-party-beta-stealth")
    party_c = KeyPair.from_seed(b"v18-party-gamma-stealth")
    party_d = KeyPair.from_seed(b"v18-party-delta-stealth")
    parties_8 = [KeyPair.from_seed(f"v18-max8-party-{i}".encode()) for i in range(8)]
    parties_17 = [KeyPair.from_seed(f"v18-over17-party-{i}".encode()) for i in range(17)]
    sponsor_kp = KeyPair.from_seed(b"v18-fee-sponsor")
    attacker_kp = KeyPair.from_seed(b"v18-attacker")

    ret_trees = [
        p2pk_ergo_tree_hex(KeyPair.from_seed(f"v18-collateral-return-{i}".encode()).pubkey)
        for i in range(4)
    ]
    ret_hashes = [blake2b256(bytes.fromhex(t)) for t in ret_trees]
    attacker_tree = p2pk_ergo_tree_hex(attacker_kp.pubkey)

    def mk_obligation_box(
        *,
        debtor_pk: bytes,
        creditor_pk: bytes,
        commit_c: bytes,
        bill_id32: bytes,
        spec_hash32: bytes,
        ret_hash32: bytes,
        value: int = min_box_val,
        maturity: int = maturity_h,
        min_val: int = min_box_val,
        cycle_count: int = 0,
        min_delta: int = 0,
        token_id: str | None = auth_token_id,
        tx_hex: str = "11" * 32,
        index: int = 0,
    ) -> dict:
        assets = [{"tokenId": token_id, "amount": 1}] if token_id else []
        return make_ergo_box(
            value=value,
            ergo_tree_hex=v18_tree,
            creation_height=h_cur - 10,
            assets=assets,
            registers={
                "R4": sigma_coll_byte(debtor_pk + creditor_pk),
                "R5": sigma_group_element(commit_c),
                "R6": sigma_coll_byte(bill_id32 + spec_hash32),
                "R7": sigma_coll_long([maturity, min_val, cycle_count, min_delta]),
                "R8": sigma_coll_byte(ret_hash32),
            },
            tx_id_hex=tx_hex,
            index=index,
        )

    def _ctx(
        *,
        self_box: dict,
        inputs: list[dict],
        outputs: list[dict],
        extension: dict,
        height: int = h_cur,
    ) -> dict:
        idx = next(i for i, b in enumerate(inputs) if b["boxId"] == self_box["boxId"])
        return make_ergo_like_context(
            height=height,
            boxes_to_spend=inputs,
            outputs=outputs,
            self_index=idx,
            extension=extension,
        )

    def build_cycle_fixture(
        *,
        tag: str,
        parties: list[KeyPair],
        amounts: list[int],
        delta: int,
        fee_value: int = 1_000_000,
        width: int = 1,
        floors: list[int] | None = None,
        dual: bool = False,
        witness_floor: int | None = None,
    ) -> dict:
        k = len(parties)
        assert len(amounts) == k and delta >= 1
        c_delta, r_delta = fast_pedersen_commit(delta, int.from_bytes(blake2b256(f"{tag}:r_delta".encode()), "big") % (N - 1) + 1)
        keys = [[] for _ in parties] + [[int.from_bytes(sponsor_kp.secret_bytes, "big")]]
        floors = floors or [0] * k
        assert len(floors) == k
        floor = max(1000, *floors) if witness_floor is None else witness_floor
        delta_bits = build_range64_bits(delta - floor, r_delta, keys[0], width)

        in_boxes: list[dict] = []
        out_boxes: list[dict] = []
        delta_r_pts: list[bytes] = []
        out_bits: list[list[bytes] | None] = []
        r_ins: list[int] = []
        r_outs: list[int | None] = []
        bill_ids: list[bytes] = []
        spec_hashes: list[bytes] = []

        for i in range(k):
            deb = parties[i].pubkey
            cred = parties[(i + 1) % k].pubkey
            ret = ret_hashes[i % len(ret_hashes)]
            if dual:
                ret += blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(cred)))
            r_in = int.from_bytes(blake2b256(f"{tag}:r_in:{i}".encode()), "big") % (N - 1) + 1
            c_in, _ = fast_pedersen_commit(amounts[i], r_in)
            bid = blake2b256(f"{tag}:bill:{i}".encode())
            sh = blake2b256(f"{tag}:spec:{i}".encode())
            r_ins.append(r_in)
            bill_ids.append(bid)
            spec_hashes.append(sh)

            in_b = mk_obligation_box(
                debtor_pk=deb,
                creditor_pk=cred,
                commit_c=c_in,
                bill_id32=bid,
                spec_hash32=sh,
                ret_hash32=ret,
                min_delta=floors[i],
                value=min_box_val,
                cycle_count=0,
                tx_hex=blake2b256(f"{tag}:in_tx:{i}".encode()).hex(),
                index=i,
            )
            in_boxes.append(in_b)

            residual = amounts[i] - delta
            assert residual >= 0
            if residual > 0:
                r_out = int.from_bytes(blake2b256(f"{tag}:r_out:{i}".encode()), "big") % (N - 1) + 1
                dr = (r_in - r_delta - r_out) % N
                if dr == 0:
                    r_out = (r_out + 1) % N or 1
                    dr = (r_in - r_delta - r_out) % N
                c_out, _ = fast_pedersen_commit(residual, r_out)
                dr_pt = KeyPair.from_secret(dr.to_bytes(32, "big")).pubkey
                out_b = mk_obligation_box(
                    debtor_pk=deb,
                    creditor_pk=cred,
                    commit_c=c_out,
                    bill_id32=bid,
                    spec_hash32=sh,
                    ret_hash32=ret,
                    min_delta=floors[i],
                    value=min_box_val,
                    cycle_count=1,
                    tx_hex=blake2b256(f"{tag}:out_tx".encode()).hex(),
                    index=i,
                )
                out_boxes.append(out_b)
                delta_r_pts.append(dr_pt)
                out_bits.append(build_range64_bits(residual, r_out, keys[i], width))
                r_outs.append(r_out)
            else:
                dr = (r_in - r_delta) % N
                assert dr != 0
                dr_pt = KeyPair.from_secret(dr.to_bytes(32, "big")).pubkey
                out_b = make_ergo_box(
                    value=min_box_val,
                    ergo_tree_hex=ret_trees[i % len(ret_trees)],
                    creation_height=h_cur,
                    assets=[],
                    tx_id_hex=blake2b256(f"{tag}:out_tx".encode()).hex(),
                    index=i,
                )
                out_boxes.append(out_b)
                delta_r_pts.append(dr_pt)
                out_bits.append(None)
                r_outs.append(None)

            keys[0].append(dr)

        sponsor = make_ergo_box(
            value=fee_value,
            ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
            creation_height=h_cur - 5,
            tx_id_hex=blake2b256(f"{tag}:sponsor".encode()).hex(),
            index=k,
        )
        fee_box = make_ergo_box(
            value=fee_value,
            ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
            creation_height=h_cur,
            tx_id_hex=blake2b256(f"{tag}:out_tx".encode()).hex(),
            index=k,
        )
        inputs = in_boxes + [sponsor]
        outputs = out_boxes + [fee_box]

        leader_ext = {
            "0": sigma_byte(0),
            "1": sigma_int(k),
            "2": sigma_group_element(c_delta),
            "3": sigma_coll_group_element(delta_r_pts),
            "4": sigma_coll_group_element(delta_bits),
        }
        if out_bits[0] is not None:
            leader_ext["5"] = sigma_coll_group_element(out_bits[0])

        follower_exts: list[dict] = []
        for i in range(1, k):
            fext = {"0": sigma_byte(0), "1": sigma_int(i)}
            if out_bits[i] is not None:
                fext["4"] = sigma_coll_group_element(out_bits[i])  # type: ignore[arg-type]
            follower_exts.append(fext)

        return {
            "amounts": amounts,
            "delta": delta,
            "creditors": [p.secret_bytes.hex() for p in parties[1:] + parties[:1]],
            "keys": keys,
            "k": k,
            "c_delta": c_delta,
            "r_delta": r_delta,
            "delta_bits": delta_bits,
            "delta_r_pts": delta_r_pts,
            "out_bits": out_bits,
            "r_ins": r_ins,
            "r_outs": r_outs,
            "bill_ids": bill_ids,
            "spec_hashes": spec_hashes,
            "in_boxes": in_boxes,
            "out_boxes": out_boxes,
            "sponsor": sponsor,
            "fee_box": fee_box,
            "inputs": inputs,
            "outputs": outputs,
            "leader_ext": leader_ext,
            "follower_exts": follower_exts,
        }

    # ------------------------------------------------------------------
    # Canonical positive cycle fixtures
    # ------------------------------------------------------------------
    # 1) 3-node partial compression (all 3 survive)
    fx3_partial = build_cycle_fixture(
        tag="fx3-partial",
        parties=[party_a, party_b, party_c],
        amounts=[500_000, 400_000, 350_000],
        delta=300_000,
    )
    # 2) 3-node 100% full wipeout (all 3 extinguish, 3 auth tokens burned -> 0!)
    fx3_wipeout = build_cycle_fixture(
        tag="fx3-wipeout",
        parties=[party_a, party_b, party_c],
        amounts=[1_000_000, 1_000_000, 1_000_000],
        delta=1_000_000,
    )
    # 3) 4-party $10,000,000 ($10M) mixed cycle (98.0% compression: 2 survive + 2 extinguish!)
    #    Amounts in USD cents: $2.60M, $2.50M, $2.45M, $2.45M -> gross $10.00M, Delta = $2.45M
    #    Total cancelled = 4 * $2.45M = $9.80M (98.0%), residuals = $0.15M, $0.05M, $0, $0
    fx4_10m = build_cycle_fixture(
        tag="fx4-10m-mixed",
        parties=[party_a, party_b, party_c, party_d],
        amounts=[260_000_000, 250_000_000, 245_000_000, 245_000_000],
        delta=245_000_000,
    )
    # Original upper-bound fixture, retained for paired cost measurements.
    fx8_max = build_cycle_fixture(
        tag="fx8-max-k",
        parties=parties_8,
        amounts=[1_050_000, 1_040_000, 1_030_000, 1_020_000, 1_010_000, 1_000_000, 1_000_000, 1_080_000],
        delta=1_000_000,
    )
    # 17-party over-max-K fixture (for adv14 rejection)
    fx17_over = build_cycle_fixture(
        tag="fx17-over-max",
        parties=parties_17,
        amounts=[500_000] * 17,
        delta=500_000,
    )

    # Action 1 fixtures (single V18 box)
    single_box = fx3_partial["in_boxes"][0]
    single_sponsor = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
        creation_height=h_cur - 5,
        tx_id_hex="a1" * 32,
        index=1,
    )
    single_ret_out = make_ergo_box(
        value=min_box_val,
        ergo_tree_hex=ret_trees[0],
        creation_height=h_cur,
        assets=[],
        tx_id_hex="a2" * 32,
        index=0,
    )
    single_fee_out = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=h_cur,
        tx_id_hex="a2" * 32,
        index=1,
    )

    # ------------------------------------------------------------------
    # Adversarial fixtures
    # ------------------------------------------------------------------
    # Adv 1: Delta == 0 no-op spam (C_delta = 0*H + r*G -> C_delta * (-H) = -H + r*G; cannot reconstruct 0-bit range!)
    c_zero, r_zero = pedersen_commit(0, 1234567)
    bits_zero = build_range64_bits(0, r_zero)
    adv1_outs = []
    adv1_drs = []
    for i in range(3):
        r_out = fx3_partial["r_outs"][i]
        assert r_out is not None
        dr = (fx3_partial["r_ins"][i] - r_zero - r_out) % N
        c_same, _ = pedersen_commit([500_000, 400_000, 350_000][i], r_out)
        adv1_drs.append(KeyPair.from_secret(dr.to_bytes(32, "big")).pubkey)
        b_copy = dict(fx3_partial["out_boxes"][i], additionalRegisters=dict(fx3_partial["out_boxes"][i]["additionalRegisters"], R5=sigma_group_element(c_same)))
        adv1_outs.append(b_copy)
    adv1_out0_bits = build_range64_bits(500_000, fx3_partial["r_outs"][0])  # type: ignore[arg-type]

    # Adv 2: Negative residual underflow (Delta = 400k > edge 2's 350k -> v_2' = -50k mod N!)
    c_delta_400k, r_d400 = pedersen_commit(400_000, 999888777)
    c_neg_res, r_neg_res = fast_pedersen_commit((N - 50_000) % N, 555444333)
    fake_pos_bits_neg = build_range64_bits(50_000, r_neg_res)
    adv2_out2 = dict(
        fx3_partial["out_boxes"][2],
        additionalRegisters=dict(fx3_partial["out_boxes"][2]["additionalRegisters"], R5=sigma_group_element(c_neg_res)),
    )
    adv2_outputs = [fx3_partial["out_boxes"][0], fx3_partial["out_boxes"][1], adv2_out2, fx3_partial["fee_box"]]

    # Adv 3: Mismatched Delta inflation (Edge 1 tries to subtract 200k instead of shared Delta=300k!)
    c_inflated_out1, r_inf1 = pedersen_commit(200_000, fx3_partial["r_outs"][1])  # 400k - 200k instead of 400k - 300k!
    adv3_out1 = dict(
        fx3_partial["out_boxes"][1],
        additionalRegisters=dict(fx3_partial["out_boxes"][1]["additionalRegisters"], R5=sigma_group_element(c_inflated_out1)),
    )
    adv3_outputs = [fx3_partial["out_boxes"][0], adv3_out1, fx3_partial["out_boxes"][2], fx3_partial["fee_box"]]

    # Adv 4a: Dropped edge / broken open cycle (A -> B -> C -> D where cred_2 = D != deb_0 = A)
    broken_in2 = mk_obligation_box(
        debtor_pk=party_c.pubkey,
        creditor_pk=party_d.pubkey,  # broken closure: D != A!
        commit_c=pedersen_commit(350_000, fx3_partial["r_ins"][2])[0],
        bill_id32=fx3_partial["bill_ids"][2],
        spec_hash32=fx3_partial["spec_hashes"][2],
        ret_hash32=ret_hashes[2],
        tx_hex="4a" * 32,
        index=2,
    )
    broken_out2 = mk_obligation_box(
        debtor_pk=party_c.pubkey,
        creditor_pk=party_d.pubkey,
        commit_c=pedersen_commit(50_000, fx3_partial["r_outs"][2])[0],  # type: ignore[arg-type]
        bill_id32=fx3_partial["bill_ids"][2],
        spec_hash32=fx3_partial["spec_hashes"][2],
        ret_hash32=ret_hashes[2],
        cycle_count=1,
        tx_hex="4b" * 32,
        index=2,
    )

    # Adv 4b: Bilateral K=2 cycle rejected (below K >= 3 multilateral threshold)
    k2_in0 = mk_obligation_box(
        debtor_pk=party_a.pubkey,
        creditor_pk=party_b.pubkey,
        commit_c=pedersen_commit(500_000, 101)[0],
        bill_id32=blake2b256(b"k2-0"),
        spec_hash32=blake2b256(b"k2-s0"),
        ret_hash32=ret_hashes[0],
        tx_hex="4c" * 32,
        index=0,
    )
    k2_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_a.pubkey,
        commit_c=pedersen_commit(500_000, 102)[0],
        bill_id32=blake2b256(b"k2-1"),
        spec_hash32=blake2b256(b"k2-s1"),
        ret_hash32=ret_hashes[1],
        tx_hex="4d" * 32,
        index=1,
    )

    # Adv 5a: Duplicate node (figure-8: A -> B -> A -> B -> A on 4 edges -> deb_0 == deb_2!)
    fig8_in2 = mk_obligation_box(
        debtor_pk=party_a.pubkey,
        creditor_pk=party_d.pubkey,
        commit_c=pedersen_commit(245_000_000, fx4_10m["r_ins"][2])[0],
        bill_id32=fx4_10m["bill_ids"][2],
        spec_hash32=fx4_10m["spec_hashes"][2],
        ret_hash32=ret_hashes[2],
        tx_hex="5a" * 32,
        index=2,
    )
    fig8_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_a.pubkey,  # closes back to A early -> A appears twice!
        commit_c=pedersen_commit(250_000_000, fx4_10m["r_ins"][1])[0],
        bill_id32=fx4_10m["bill_ids"][1],
        spec_hash32=fx4_10m["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        tx_hex="5b" * 32,
        index=1,
    )

    # Adv 5b: Duplicate billId32 replay (edge 1 reuses edge 0's billId32)
    dup_bid_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(400_000, fx3_partial["r_ins"][1])[0],
        bill_id32=fx3_partial["bill_ids"][0],  # duplicate billId32!
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        tx_hex="5c" * 32,
        index=1,
    )
    dup_bid_out1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(100_000, fx3_partial["r_outs"][1])[0],  # type: ignore[arg-type]
        bill_id32=fx3_partial["bill_ids"][0],
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        cycle_count=1,
        tx_hex="5d" * 32,
        index=1,
    )

    # Adv 6: Unauthenticated fake bill injection (wrong authTokenId on edge 1)
    unauth_in1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(400_000, fx3_partial["r_ins"][1])[0],
        bill_id32=fx3_partial["bill_ids"][1],
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        token_id=fake_auth_token_id,
        tx_hex="6a" * 32,
        index=1,
    )
    unauth_out1 = mk_obligation_box(
        debtor_pk=party_b.pubkey,
        creditor_pk=party_c.pubkey,
        commit_c=pedersen_commit(100_000, fx3_partial["r_outs"][1])[0],  # type: ignore[arg-type]
        bill_id32=fx3_partial["bill_ids"][1],
        spec_hash32=fx3_partial["spec_hashes"][1],
        ret_hash32=ret_hashes[1],
        cycle_count=1,
        token_id=fake_auth_token_id,
        tx_hex="6b" * 32,
        index=1,
    )

    # Adv 7: Blinding factor cheat (tampered deltaR_1 point breaks C_1 == C_delta * C_1' * deltaR_1)
    bad_drs = list(fx3_partial["delta_r_pts"])
    bad_drs[1] = attacker_kp.pubkey
    adv7_ext = dict(fx3_partial["leader_ext"], **{"3": sigma_coll_group_element(bad_drs)})

    # Adv 8a: ERG collateral siphon from obligation OUTPUTS(0) (drains 100k nanoERG)
    siphon_out0 = dict(fx3_partial["out_boxes"][0], value=min_box_val - 100_000)
    siphon_fee = dict(fx3_partial["fee_box"], value=1_100_000)
    adv8a_outputs = [siphon_out0, fx3_partial["out_boxes"][1], fx3_partial["out_boxes"][2], siphon_fee]

    # Adv 8b: Excessive miner fee (> 2,000,000 nanoERG cap)
    big_sponsor = make_ergo_box(
        value=2_500_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
        creation_height=h_cur - 5,
        tx_id_hex="8b" * 32,
        index=3,
    )
    big_fee = make_ergo_box(
        value=2_500_000,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=h_cur,
        tx_id_hex="8c" * 32,
        index=3,
    )
    adv8b_inputs = fx3_partial["in_boxes"] + [big_sponsor]
    adv8b_outputs = fx3_partial["out_boxes"] + [big_fee]

    # Adv 9a: Fake extinguish redirecting collateral to attacker script instead of R8
    stolen_ret_out2 = make_ergo_box(
        value=min_box_val,
        ergo_tree_hex=attacker_tree,
        creation_height=h_cur,
        assets=[],
        tx_id_hex="9a" * 32,
        index=2,
    )
    adv9a_outputs = [fx3_wipeout["out_boxes"][0], fx3_wipeout["out_boxes"][1], stolen_ret_out2, fx3_wipeout["fee_box"]]

    # Adv 9b: Extinguish auth-token escape (sneaking burned authTokenId into a rogue output!)
    rogue_tok_out = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=attacker_tree,
        creation_height=h_cur,
        assets=[{"tokenId": auth_token_id, "amount": 1}],
        tx_id_hex="9b" * 32,
        index=4,
    )
    adv9b_sponsor = make_ergo_box(
        value=2_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
        creation_height=h_cur - 5,
        tx_id_hex="9c" * 32,
        index=3,
    )
    adv9b_inputs = fx3_wipeout["in_boxes"] + [adv9b_sponsor]
    adv9b_outputs = fx3_wipeout["out_boxes"] + [fx3_wipeout["fee_box"], rogue_tok_out]

    # Adv 10: Forge the low digit and break Horner reconstruction.
    forged_bits = list(fx3_partial["out_bits"][1])  # type: ignore[arg-type]
    # The signed benchmark also tests a digit of 2 that preserves reconstruction.
    forged_lsb_pt = _point_add(decode_point(forged_bits[-1]), H_POINT)
    assert forged_lsb_pt is not None
    forged_bits[-1] = encode_point(forged_lsb_pt)
    adv10_fext = {"0": sigma_byte(0), "1": sigma_int(1), "4": sigma_coll_group_element(forged_bits)}

    # Adv 11: Spoofed follower spent alongside non-V18 INPUTS(0)
    non_v18_in0 = make_ergo_box(
        value=min_box_val,
        ergo_tree_hex=attacker_tree,
        creation_height=h_cur - 5,
        assets=[{"tokenId": auth_token_id, "amount": 1}],
        tx_id_hex="1a" * 32,
        index=0,
    )
    adv11_inputs = [non_v18_in0] + fx3_partial["in_boxes"]
    adv11_outputs = [non_v18_in0] + fx3_partial["out_boxes"]

    # Adv 12: Self-loop obligation (debtorTag == creditorTag)
    self_loop_in0 = mk_obligation_box(
        debtor_pk=party_a.pubkey,
        creditor_pk=party_a.pubkey,
        commit_c=pedersen_commit(500_000, fx3_partial["r_ins"][0])[0],
        bill_id32=fx3_partial["bill_ids"][0],
        spec_hash32=fx3_partial["spec_hashes"][0],
        ret_hash32=ret_hashes[0],
        tx_hex="1c" * 32,
        index=0,
    )
    adv12_inputs = [self_loop_in0, fx3_partial["in_boxes"][1], fx3_partial["in_boxes"][2], fx3_partial["sponsor"]]

    # Adv 13: Cross-action leader hijack (INPUTS(0) tries Action 1 while Followers are in INPUTS!)
    adv13_ext = {"0": sigma_byte(1)}

    # Adv 15 (v0.9.4 proactive V18 audit): Malformed R4 with 0x00*33 identity point trying Action 1 zero-sig bypass!
    identity_r4_box = mk_obligation_box(
        debtor_pk=b"\x00" * 33,
        creditor_pk=party_b.pubkey,
        commit_c=pedersen_commit(500_000, fx3_partial["r_ins"][0])[0],
        bill_id32=fx3_partial["bill_ids"][0],
        spec_hash32=fx3_partial["spec_hashes"][0],
        ret_hash32=ret_hashes[0],
        tx_hex="1e" * 32,
        index=0,
    )

    # ------------------------------------------------------------------
    # Original scenarios: (name, expect_ok, ctx, check_fn)
    # ------------------------------------------------------------------
    scenarios: list[tuple[str, bool, dict, object]] = [
        # === 12 POSITIVE SCENARIOS ===
        (
            "v18_3cycle_partial_leader_in0",
            True,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx3_partial["delta_r_pts"]},
                min_cor_count=128,
            ),
        ),
        (
            "v18_3cycle_partial_follower_in1",
            True,
            _ctx(
                self_box=fx3_partial["in_boxes"][1],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["follower_exts"][0],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        (
            "v18_3cycle_partial_follower_in2",
            True,
            _ctx(
                self_box=fx3_partial["in_boxes"][2],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["follower_exts"][1],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        (
            "v18_3cycle_100pct_wipeout_leader_in0",
            True,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][0],
                inputs=fx3_wipeout["inputs"],
                outputs=fx3_wipeout["outputs"],
                extension=fx3_wipeout["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx3_wipeout["delta_r_pts"]},
                min_cor_count=64,
            ),
        ),
        (
            "v18_3cycle_100pct_wipeout_follower_in1",
            True,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][1],
                inputs=fx3_wipeout["inputs"],
                outputs=fx3_wipeout["outputs"],
                extension=fx3_wipeout["follower_exts"][0],
            ),
            lambda v: assert_sigma_prop_exact(v, exact_single_dlog=party_c.pubkey.hex()),
        ),
        (
            "v18_4cycle_10m_mixed_leader_in0",
            True,
            _ctx(
                self_box=fx4_10m["in_boxes"][0],
                inputs=fx4_10m["inputs"],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx4_10m["delta_r_pts"]},
                min_cor_count=128,
            ),
        ),
        (
            "v18_4cycle_10m_mixed_surviving_follower_in1",
            True,
            _ctx(
                self_box=fx4_10m["in_boxes"][1],
                inputs=fx4_10m["inputs"],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["follower_exts"][0],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        (
            "v18_4cycle_10m_mixed_extinguished_follower_in2",
            True,
            _ctx(
                self_box=fx4_10m["in_boxes"][2],
                inputs=fx4_10m["inputs"],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["follower_exts"][1],
            ),
            lambda v: assert_sigma_prop_exact(v, exact_single_dlog=party_d.pubkey.hex()),
        ),
        (
            "v18_action1_coop_bilateral_extinguish",
            True,
            _ctx(
                self_box=single_box,
                inputs=[single_box, single_sponsor],
                outputs=[single_ret_out, single_fee_out],
                extension={"0": sigma_byte(1)},
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={party_a.pubkey.hex(), party_b.pubkey.hex()},
            ),
        ),
        (
            "v18_action1_maturity_collateral_release",
            True,
            _ctx(
                self_box=single_box,
                inputs=[single_box, single_sponsor],
                outputs=[single_ret_out, single_fee_out],
                extension={"0": sigma_byte(1)},
                height=maturity_h,
            ),
            lambda v: assert_sigma_prop_exact(v, exact_single_dlog=party_b.pubkey.hex()),
        ),
        (
            "v18_8cycle_max_k_leader_in0",
            True,
            _ctx(
                self_box=fx8_max["in_boxes"][0],
                inputs=fx8_max["inputs"],
                outputs=fx8_max["outputs"],
                extension=fx8_max["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(
                v,
                required_dlogs={p.hex() for p in fx8_max["delta_r_pts"]},
                min_cor_count=128,
            ),
        ),
        (
            "v18_8cycle_max_k_follower_in7",
            True,
            _ctx(
                self_box=fx8_max["in_boxes"][7],
                inputs=fx8_max["inputs"],
                outputs=fx8_max["outputs"],
                extension=fx8_max["follower_exts"][6],
            ),
            lambda v: assert_sigma_prop_exact(v, min_cor_count=64),
        ),
        # === 19 HOSTILE EXPLOIT REJECTIONS ===
        (
            "adv1_delta_zero_noop_spam",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=adv1_outs + [fx3_partial["fee_box"]],
                extension={
                    "0": sigma_byte(0),
                    "1": sigma_int(3),
                    "2": sigma_group_element(c_zero),
                    "3": sigma_coll_group_element(adv1_drs),
                    "4": sigma_coll_group_element(bits_zero),
                    "5": sigma_coll_group_element(adv1_out0_bits),
                },
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv2_negative_residual_underflow",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][2],
                inputs=fx3_partial["inputs"],
                outputs=adv2_outputs,
                extension={
                    "0": sigma_byte(0),
                    "1": sigma_int(2),
                    "4": sigma_coll_group_element(fake_pos_bits_neg),
                },
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv3_mismatched_delta_inflation",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=adv3_outputs,
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv4a_dropped_edge_broken_cycle",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=[fx3_partial["in_boxes"][0], fx3_partial["in_boxes"][1], broken_in2, fx3_partial["sponsor"]],
                outputs=[fx3_partial["out_boxes"][0], fx3_partial["out_boxes"][1], broken_out2, fx3_partial["fee_box"]],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv4b_bilateral_k2_cycle_rejected",
            False,
            _ctx(
                self_box=k2_in0,
                inputs=[k2_in0, k2_in1, fx3_partial["sponsor"]],
                outputs=[fx3_wipeout["out_boxes"][0], fx3_wipeout["out_boxes"][1], fx3_partial["fee_box"]],
                extension={
                    "0": sigma_byte(0),
                    "1": sigma_int(2),
                    "2": sigma_group_element(c_delta_400k),
                    "3": sigma_coll_group_element(fx3_partial["delta_r_pts"][:2]),
                    "4": sigma_coll_group_element(build_range64_bits(399_999, r_d400)),
                },
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv5a_duplicate_node_figure8_replay",
            False,
            _ctx(
                self_box=fx4_10m["in_boxes"][0],
                inputs=[fx4_10m["in_boxes"][0], fig8_in1, fig8_in2, fx4_10m["in_boxes"][3], fx4_10m["sponsor"]],
                outputs=fx4_10m["outputs"],
                extension=fx4_10m["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv5b_duplicate_bill_id_replay",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=[fx3_partial["in_boxes"][0], dup_bid_in1, fx3_partial["in_boxes"][2], fx3_partial["sponsor"]],
                outputs=[fx3_partial["out_boxes"][0], dup_bid_out1, fx3_partial["out_boxes"][2], fx3_partial["fee_box"]],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv6_unauthenticated_fake_bill_injection",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=[fx3_partial["in_boxes"][0], unauth_in1, fx3_partial["in_boxes"][2], fx3_partial["sponsor"]],
                outputs=[fx3_partial["out_boxes"][0], unauth_out1, fx3_partial["out_boxes"][2], fx3_partial["fee_box"]],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv7_blinding_factor_cheat",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=adv7_ext,
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv8a_erg_collateral_siphon",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=adv8a_outputs,
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv8b_excessive_miner_fee_siphon",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=adv8b_inputs,
                outputs=adv8b_outputs,
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv9a_fake_extinguish_wrong_return_script",
            False,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][0],
                inputs=fx3_wipeout["inputs"],
                outputs=adv9a_outputs,
                extension=fx3_wipeout["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv9b_extinguish_auth_token_escape",
            False,
            _ctx(
                self_box=fx3_wipeout["in_boxes"][0],
                inputs=adv9b_inputs,
                outputs=adv9b_outputs,
                extension=fx3_wipeout["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv10_forged_range_bit_commitment",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][1],
                inputs=fx3_partial["inputs"],
                outputs=fx3_partial["outputs"],
                extension=adv10_fext,
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv11_spoofed_follower_non_v18_leader",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=adv11_inputs,
                outputs=adv11_outputs,
                extension={"0": sigma_byte(0), "1": sigma_int(1), "4": sigma_coll_group_element(fx3_partial["out_bits"][0])},  # type: ignore[arg-type]
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv12_self_loop_obligation",
            False,
            _ctx(
                self_box=self_loop_in0,
                inputs=adv12_inputs,
                outputs=fx3_partial["outputs"],
                extension=fx3_partial["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv13_cross_action_leader_hijack",
            False,
            _ctx(
                self_box=fx3_partial["in_boxes"][0],
                inputs=fx3_partial["inputs"],
                outputs=[single_ret_out, single_fee_out],
                extension=adv13_ext,
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv14_exceeds_max_k16_rejected",
            False,
            _ctx(
                self_box=fx17_over["in_boxes"][0],
                inputs=fx17_over["inputs"],
                outputs=fx17_over["outputs"],
                extension=fx17_over["leader_ext"],
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        (
            "adv15_identity_point_r4_blocked",
            False,
            _ctx(
                self_box=identity_r4_box,
                inputs=[identity_r4_box, single_sponsor],
                outputs=[single_ret_out, single_fee_out],
                extension={"0": sigma_byte(1)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
    ]

    if "--replay-recovery" in sys.argv:
        return replay_recovery_suite(18, http_json)
    recovery = run_recovery_suite(18, http_json)
    hardening = []

    def hardened(name, ctx, expected, *, authorized=True):
        assert_fixture_balanced(ctx)
        st, resp = http_json("POST", "/script/executeWithContext", {
            "script": v18_src, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx,
        })
        if st != 200 or not isinstance(resp, dict):
            raise AssertionError(f"{name}: HTTP {st} {str(resp)[:500]}")
        prop = resp["value"]
        assert expected(prop), (name, prop)
        hardening.append(dict(name=name, expect_ok=authorized, passed=True,
                              cost=resp["cost"], sigma_result=prop, context=ctx))
        print(f"[PASS] {name:48s} cost={resp['cost']:6d} -> {sigma_kind(prop)}")

    # A valid legacy delta-minus-one witness must fail below the protocol floor.
    # For a configured floor, even a valid protocol-floor witness must fail.
    for name, delta, floors, witness_floor, accepted in (
        ("delta_1_dust_churn", 1, [0, 0, 0], 1, False),
        ("delta_protocol_floor_minus_1", 999, [0, 0, 0], 1, False),
        ("delta_min_floor_minus_1", 1499, [1000, 1500, 0], 1000, False),
        ("delta_at_protocol_floor", 1000, [0, 0, 0], None, True),
        ("delta_at_highest_edge_floor", 1500, [1000, 1500, 0], None, True),
        ("invalid_edge_floor_1", 1500, [0, 1, 0], None, False),
        ("invalid_edge_floor_negative", 1500, [0, -1, 0], None, False),
    ):
        fx = build_cycle_fixture(tag=name, parties=[party_a, party_b, party_c],
                                 amounts=[2000, 2000, 2000], delta=delta,
                                 floors=floors, witness_floor=witness_floor, dual=True)
        required = {p.hex() for p in fx["delta_r_pts"]} | {party_b.pubkey.hex()}
        check = (lambda prop, required=required: count_cor_nodes(prop) == 128 and
                 assert_sigma_prop_exact(prop, required_dlogs=required, min_cor_count=128)) if accepted else (
                     lambda prop: assert_sigma_prop_exact(prop, expect_trivial=False))
        hardened(name, _ctx(self_box=fx["in_boxes"][0], inputs=fx["inputs"],
                           outputs=fx["outputs"], extension=fx["leader_ext"]), check, authorized=accepted)

    # Dual R8 separates default to creditor from return to debtor. One block
    # before rescue, both signatures are still required for a debtor payout.
    debtor_tree = p2pk_ergo_tree_hex(party_a.pubkey)
    creditor_tree = p2pk_ergo_tree_hex(party_b.pubkey)
    debtor_hash = blake2b256(bytes.fromhex(debtor_tree))
    creditor_hash = blake2b256(bytes.fromhex(creditor_tree))
    dual_box = dict(single_box, additionalRegisters=dict(single_box["additionalRegisters"],
                                                       R8=sigma_coll_byte(debtor_hash + creditor_hash)))
    both = cand(party_a.pubkey, party_b.pubkey)
    for name, height, tree, expected, authorized in (
        ("dual_r8_creditor_before_maturity", maturity_h - 1, creditor_tree, both, False),
        ("dual_r8_creditor_at_maturity", maturity_h, creditor_tree, dlog(party_b.pubkey), True),
        ("dual_r8_debtor_before_grace", maturity_h + 2159, debtor_tree, both, False),
        ("dual_r8_debtor_at_grace", maturity_h + 2160, debtor_tree, dlog(party_a.pubkey), True),
        ("dual_r8_debtor_after_grace", maturity_h + 2161, debtor_tree, dlog(party_a.pubkey), True),
        ("dual_r8_creditor_after_grace", maturity_h + 2160, creditor_tree, dlog(party_b.pubkey), True),
        ("dual_r8_redirect_requires_both", maturity_h + 2160, attacker_tree, both, False),
    ):
        payout = dict(single_ret_out, ergoTree=tree)
        ctx = _ctx(self_box=dual_box, inputs=[dual_box, single_sponsor],
                   outputs=[payout, single_fee_out], extension={"0": sigma_byte(1)}, height=height)
        hardened(name, ctx, lambda prop, expected=expected: prop == expected, authorized=authorized)

    for name, ret, expected in (
        ("legacy_r8_no_debtor_rescue", creditor_hash, both),
        ("dual_r8_invalid_length", debtor_hash + b"x", {"op": -46, "condition": False}),
        ("dual_r8_recursive_debtor", blake2b256(bytes.fromhex(v18_tree)) + creditor_hash, {"op": -46, "condition": False}),
        ("dual_r8_recursive_creditor", debtor_hash + blake2b256(bytes.fromhex(v18_tree)), {"op": -46, "condition": False}),
    ):
        box = dict(single_box, additionalRegisters=dict(single_box["additionalRegisters"], R8=sigma_coll_byte(ret)))
        ctx = _ctx(self_box=box, inputs=[box, single_sponsor],
                   outputs=[dict(single_ret_out, ergoTree=debtor_tree), single_fee_out],
                   extension={"0": sigma_byte(1)}, height=maturity_h + 2160)
        hardened(name, ctx, lambda prop, expected=expected: prop == expected, authorized=False)

    # Underfunding cannot turn a debtor rescue into a unilateral spend.
    ctx = _ctx(self_box=dual_box, inputs=[dual_box, single_sponsor],
               outputs=[dict(single_ret_out, ergoTree=debtor_tree, value=min_box_val - 1),
                        dict(single_fee_out, value=single_fee_out["value"] + 1)],
               extension={"0": sigma_byte(1)}, height=maturity_h + 2160)
    hardened("dual_r8_underpay_requires_both", ctx, lambda prop: prop == both, authorized=False)

    shared = dict(dual_box, additionalRegisters=dict(dual_box["additionalRegisters"],
                                                    R8=sigma_coll_byte(debtor_hash * 2)))
    ctx = _ctx(self_box=shared, inputs=[shared, single_sponsor],
               outputs=[dict(single_ret_out, ergoTree=debtor_tree), single_fee_out],
               extension={"0": sigma_byte(1)}, height=maturity_h + 2160)
    either = {"op": -105, "args": [dlog(party_a.pubkey), dlog(party_b.pubkey)]}
    hardened("dual_r8_shared_destination_either_signer", ctx, lambda prop: prop == either)
    results = []
    passed = 0
    adv_rejected = 0
    for name, expect_ok, ctx, check_fn in scenarios:
        if expect_ok:
            assert_fixture_balanced(ctx)
        payload = {"script": v18_src, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx}
        st, resp = http_json("POST", "/script/executeWithContext", payload)
        if st != 200 or not isinstance(resp, dict):
            print(f"FAIL {name}: HTTP {st} {resp}")
            return 1
        val = resp["value"]
        cost = int(resp["cost"])
        ok = bool(check_fn(val))
        if ok:
            passed += 1
            if not expect_ok:
                adv_rejected += 1
        print(f"[{'PASS' if ok else 'FAIL'}] {name:48s} cost={cost:6d} -> {sigma_kind(val)}")
        results.append(
            {
                "name": name,
                "expect_ok": expect_ok,
                "passed": ok,
                "cost": cost,
                "sigma_result": sigma_kind(val),
            }
        )
        if not ok:
            return 1

    parties = [party_a, party_b, party_c, party_d] + parties_17[4:]
    scaled = {}
    for k, survivors in [(9, 0), (12, 6), (16, 8), (16, 9), (16, 10), (16, 16)]:
        # Alternate return and residual outputs. Include a high bit at the largest K.
        order = list(range(0, k, 2)) + list(range(1, k, 2))
        amounts = [500_000] * k
        for i in order[:survivors]:
            amounts[i] += 1 + i
        if k == 16:
            amounts[0] = (1 << 64) - 1
        fx = build_cycle_fixture(tag=f"scale-{k}-{survivors}", parties=parties[:k], amounts=amounts,
                                 delta=500_000, dual=True)
        scaled[k, survivors] = fx

    # Keep the v0.9.4 totals stable for the published aggregate receipt. The
    # expanded suite is independently counted and linked to the signed profiles.
    extra = []
    for k in (12, 16):
        fx = scaled[k, k // 2]
        for i, ext in enumerate([fx["leader_ext"], *fx["follower_exts"]]):
            ext = {key: value for key, value in ext.items() if key != "3"}
            expected = 64 * (int(i == 0) + int(fx["out_bits"][i] is not None))
            required = {point.hex() for point in fx["delta_r_pts"]} if i == 0 else set()
            required.add(parties[(i + 1) % k].pubkey.hex())
            ctx = _ctx(self_box=fx["in_boxes"][i], inputs=fx["inputs"], outputs=fx["outputs"], extension=ext)
            extra.append((f"v18_k{k}_input_{i}", True, ctx, expected, required))

    def negative(name, fx, i, ext, outputs=None):
        ctx = _ctx(self_box=fx["in_boxes"][i], inputs=fx["inputs"],
                   outputs=outputs or fx["outputs"], extension=ext)
        extra.append((name, False, ctx, 0, set()))

    negative("k17_last_follower", fx17_over, 16, fx17_over["follower_exts"][-1])
    fx = scaled[16, 8]
    leader = {k: v for k, v in fx["leader_ext"].items() if k != "3"}
    negative("short_delta", fx, 0, {**leader, "4": sigma_coll_group_element(fx["delta_bits"][:-1])})
    negative("short_leader_residual", fx, 0, {**leader, "5": sigma_coll_group_element(fx["out_bits"][0][1:])})
    bits = fx["out_bits"][14]
    follow = fx["follower_exts"][13]
    negative("long_last_residual", fx, 14, {**follow, "4": sigma_coll_group_element(bits + bits[:1])})
    negative("survivor_as_extinguished", fx, 14, {"0": sigma_byte(0), "1": sigma_int(15)})
    wrapped = list(fx["outputs"])
    regs = dict(wrapped[14]["additionalRegisters"])
    regs["R5"] = sigma_group_element(fast_pedersen_commit(N - 1, fx["r_outs"][14])[0])
    wrapped[14] = dict(wrapped[14], additionalRegisters=regs)
    max_bits = build_range64_bits((1 << 64) - 1, fx["r_outs"][14])
    negative("minus_one_as_uint64_max", fx, 14, {**follow, "4": sigma_coll_group_element(max_bits)}, wrapped)

    scale_results = []
    for name, expect_ok, ctx, expected, required in extra:
        if expect_ok:
            assert_fixture_balanced(ctx)
        st, response = http_json("POST", "/script/executeWithContext", {
            "script": v18_src, "treeVersion": 1, "env": {}, "namedConstants": {}, "context": ctx,
        })
        if st != 200:
            raise ValueError(f"{name}: {response}")
        prop = response["value"]
        if expected:
            ok = count_cor_nodes(prop) == expected and assert_sigma_prop_exact(
                prop, required_dlogs=required, min_cor_count=expected)
        elif expect_ok:
            ok = assert_sigma_prop_exact(prop, exact_single_dlog=next(iter(required)))
        else:
            ok = assert_sigma_prop_exact(prop, expect_trivial=False)
        if not ok:
            raise AssertionError(name)
        scale_results.append({"name": name, "expect_ok": expect_ok, "passed": ok,
                              "cost": response["cost"], "sigma_result": sigma_kind(prop)})

    bench = benchmark(tp, v18_src, build_cycle_fixture, parties, fx4_10m, fx8_max, fx3_partial, adv3_outputs, scaled)
    for k in (12, 16):
        profile = bench["profiles"][f"binary_v1_k{k}_s{k // 2}"]
        costs = [r["cost"] for r in scale_results if r["name"].startswith(f"v18_k{k}_")]
        assert costs == profile["reduction_costs"][:k], (costs, profile["reduction_costs"])
    n_positive = sum(r["expect_ok"] for r in scale_results)
    n_negative = len(scale_results) - n_positive
    assert (passed, adv_rejected, n_positive, n_negative) == (31, 19, 28, 6)
    assert len(bench["prover_rejections"]) == 2
    report = {
        "jar_sha256": hashlib.sha256(ERGO_JAR.read_bytes()).hexdigest(),
        "hardening": {"cases_total": len(hardening), "cases_passed": len(hardening),
                      "positive_cases": sum(r["expect_ok"] for r in hardening),
                      "adversarial_rejections": sum(not r["expect_ok"] for r in hardening),
                      "results": hardening},
        "benchmark": bench,
        "scaling": {"cases_total": len(scale_results), "cases_passed": len(scale_results),
                    "positive_cases": n_positive, "adversarial_rejections": n_negative, "results": scale_results},
        "combined_vm": {"positive_cases": 12 + n_positive + sum(r["expect_ok"] for r in hardening),
                        "adversarial_rejections": adv_rejected + n_negative + sum(not r["expect_ok"] for r in hardening),
                        "cases_passed": passed + len(scale_results) + len(hardening),
                        "cases_total": len(results) + len(scale_results) + len(hardening)},
        "schema": "valun-v18-cycle-netting-vm-proofs/1",
        "compiler": f"ergo-{node_version} (unmodified sigmastate /script/executeWithContext, treeVersion=1)",
        "nums_pedersen_h_hex": NUMS_H_HEX,
        "neg_h_hex": "034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53",
        "range_bit_width": V18_RANGE_BITS,
        "range_unit_scale": V18_UNIT_SCALE,
        "contract": {
            "file": "v18_zk_cycle_netting.es",
            "ergo_tree_bytes": v18_meta["ergo_tree_bytes"],
            "ergo_tree_blake2b256": v18_meta["ergo_tree_blake2b256"],
            "p2s_address": v18_meta["p2s_address"],
        },
        "recovery": recovery,
        "cases_total": len(results),
        "cases_passed": passed,
        "positive_cases": passed - adv_rejected,
        "adversarial_rejections": adv_rejected,
        "results": results,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for fname in ("v18_zk_cycle_netting.es", "V18_CYCLE_NETTING_VM_PROOFS.json", "COMPILED_MANIFEST.json"):
        shutil.copy2(CONTRACTS_DIR / fname, PKG_DATA / fname)
    print(f"\nVERIFIED {passed}/{len(results)} V18 CYCLE NETTING VM PROOFS ({adv_rejected} ADVERSARIAL EXPLOITS REJECTED, Range{V18_RANGE_BITS})!")
    print(f"Scaling: {n_positive} accepted, {n_negative} rejected. Verified two independent proof rejections.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
