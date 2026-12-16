"""Replay V18.2 against the unmodified Ergo 6.0.8 JAR on Windows x64.

Run with python contracts/verify_v182_zk_shuffle_vm.py and a 64-bit Java 21
runtime on PATH. The loopback compiler and embedded JNI interpreter use
temporary homes and synthetic fixtures only. No wallet or broadcast.
"""

import copy
import ctypes as c
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
os.environ.update(VALUN_ERGO_API_PORT="19072", VALUN_ERGO_P2P_PORT="19052")
from contracts import verify_v18_cycle_netting_vm as v
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    serialize_ergo_box,
    sigma_byte,
    sigma_coll_byte as blob,
    sigma_coll_group_element as points,
    sigma_coll_long,
    sigma_group_element as point,
    sigma_int,
    vlq_encode,
)
from valun_core.zk_range_and_clearing import fast_pedersen_commit

from valun_core.zk_cycle_netting_v182 import (
    V182_MAX_MATURITY as MAT,
    V182_MAX_P2P_WIRE_BYTES as CAP,
    V182_COVENANT_FILENAME,
    V182_VM_PROOFS_FILENAME,
    V182_TREE_HASH,
    V182WireLimitError,
    Lot,
    Obligation,
    build_roll_witness,
    pad_cycle_to_k8,
    quaternary_witness,
    signed_size_gate,
    verify_base16_shuffle_witness,
)

N = v.N
SOURCE = HERE / V182_COVENANT_FILENAME
JAR = v.ERGO_JAR
U64, LONG, FLOOR = 2**64 - 1, 2**63 - 1, 2**62 - 1
FEE = 2_000_000
COL, HIGH = (LONG - FEE) // 8, MAT - 1

# JNI bridge adapted from Wave 2 jar_sign.py. One local frame per transaction.
P, JInt = c.c_void_p, c.c_int32


class Option(c.Structure):
    _fields_ = [("optionString", c.c_char_p), ("extraInfo", P)]


class Init(c.Structure):
    _fields_ = [
        ("version", JInt),
        ("nOptions", JInt),
        ("options", c.POINTER(Option)),
        ("ignore", c.c_ubyte),
    ]


class Value(c.Union):
    _fields_ = [("l", P), ("i", JInt), ("j", c.c_int64)]


def invoke(handle, index, result, *params):
    # Indices in the standard JNINativeInterface / JNIInvokeInterface tables.
    address = c.cast(handle, c.POINTER(c.POINTER(P)))[0][index]
    return c.CFUNCTYPE(result, P, *params)(address)


@contextmanager
def java(jar, tmp):
    binpath = Path(shutil.which("java")).resolve().parent
    with os.add_dll_directory(str(binpath)):
        lib = c.WinDLL(str(binpath / "server" / "jvm.dll"))
        create = lib.JNI_CreateJavaVM
        create.argtypes = [c.POINTER(P), c.POINTER(P), c.POINTER(Init)]
        create.restype = JInt
        # Keep the embedded verifier from holding a file logger past DestroyJavaVM on Windows.
        log = tmp / "verifier-log.xml"
        log.write_text('<configuration><root level="OFF"/></configuration>', encoding="utf8")
        options = [
            "-Dlogback.configurationFile=" + log.as_uri(),
            "-Xmx1G",
            "-XX:-UsePerfData",
            "-Djava.class.path=" + str(jar),
            "-Djava.io.tmpdir=" + str(tmp),
            "-Duser.home=" + str(tmp),
        ]
        entries = (Option * len(options))(*(Option(x.encode(), None) for x in options))
        init = Init(0x10008, len(entries), entries, 0)
        vm, env = P(), P()
        code = create(c.byref(vm), c.byref(env), c.byref(init))
        if code:
            raise RuntimeError(f"JVM startup error {code}")
        try:
            yield JNI(env)
        finally:
            invoke(vm, 3, JInt)(vm)  # DestroyJavaVM


class JNI:
    def __init__(self, env):
        self.env = env

    def raw(self, index, result, params=(), *args):
        return invoke(self.env, index, result, *params)(self.env, *args)

    def checked(self, index, result, params, *args):
        answer = self.raw(index, result, params, *args)
        if self.raw(228, c.c_ubyte):
            self.raw(16, None)  # ExceptionDescribe
            self.raw(17, None)  # ExceptionClear
            raise RuntimeError(f"Java exception at JNI slot {index}")
        return answer

    @contextmanager
    def frame(self):
        if self.checked(19, JInt, (JInt,), 8192) != 0:
            raise MemoryError()
        try:
            yield
        finally:
            self.raw(20, P, (P,), None)

    def cls(self, name):
        return self.checked(6, P, (c.c_char_p,), name.encode())

    def string(self, s):
        return self.checked(167, P, (c.c_char_p,), s.encode("ascii"))

    def obj(self, name):
        # Scala companion instance
        cls = self.cls(name + "$")
        field = self.checked(
            144, P, (P, c.c_char_p, c.c_char_p), cls, b"MODULE$", ("L" + name + "$;").encode()
        )
        return self.checked(145, P, (P, P), cls, field)

    def call(self, o, method, desc="()V", *args):
        constructor = method == "<init>"
        static = isinstance(o, str) and not constructor
        cls = self.cls(o) if isinstance(o, str) else self.checked(31, P, (P,), o)
        mid = self.checked(
            113 if static else 33, P, (P, c.c_char_p, c.c_char_p), cls, method.encode(), desc.encode()
        )
        sig, ret = desc[1:].split(")")
        types = re.findall(r"\[*(?:L[^;]+;|[ZIBJ])", sig)
        assert "".join(types) == sig and len(types) == len(args), (desc, len(args))
        values = (Value * len(types))()
        for value, t, arg in zip(values, types, args):
            if t in ("I", "B", "Z"):
                value.i = arg
            elif t == "J":
                value.j = arg
            else:
                value.l = arg
        slot, result = {
            "Z": (39, c.c_ubyte),
            "B": (42, c.c_byte),
            "I": (51, JInt),
            "J": (54, c.c_int64),
            "V": (63, None),
        }.get(ret[0], (36, P))
        if constructor:
            slot, result = 30, P
        elif static:
            slot += 80
        return self.checked(slot, result, (P, P, P), cls if isinstance(o, str) else o, mid, values)


E = "org/ergoplatform/"
S = E + "settings/"
T = E + "modifiers/mempool/ErgoTransaction"
SEQ = "Lscala/collection/IndexedSeq;"
OBJ = "Ljava/lang/Object;"
PR = "Lsigma/interpreter/ProverResult;"
EXT = "Lsigma/interpreter/ContextExtension;"
TREE_CTX = "Lsigma/ast/ErgoTree;Lsigmastate/interpreter/InterpreterContext;"
STATE = E + "nodeView/state/ErgoStateContext"
BC = "L" + E + "sdk/BlockchainParameters;"
VER = E + "wallet/interpreter/ErgoInterpreter"
PARAM = "L" + S + "Parameters;"
STX = "L" + E + "ErgoLikeTransactionTemplate;"
TRY = "Lscala/util/Try;"


class Signer:
    def __init__(self, j):
        self.j = j
        f = j.call
        config = "Lcom/typesafe/config/Config;"
        cf = "com/typesafe/config/ConfigFactory"
        base = f(cf, "parseResources", "(Ljava/lang/String;)" + config, j.string("mainnet.conf"))
        cfg = f(
            base,
            "withFallback",
            "(Lcom/typesafe/config/ConfigMergeable;)" + config,
            f(cf, "load", "()" + config),
        )
        self.none = j.obj("scala/None")
        settings = f(
            j.obj(S + "ErgoSettingsReader"),
            "fromConfig",
            "(" + config + "Lscala/Option;)L" + S + "ErgoSettings;",
            f(cfg, "resolve", "()" + config),
            self.none,
        )
        p = f(settings, "launchParameters", "()" + PARAM)
        maptype = "Lscala/collection/immutable/Map;"
        table = f(p, "parametersTable", "()" + maptype)
        version = f(
            "java/lang/Byte", "valueOf", "(B)Ljava/lang/Byte;", f(S + "Parameters", "BlockVersion", "()B")
        )
        updated = f(
            table,
            "updated",
            "(" + OBJ * 2 + ")" + maptype,
            version,
            f("java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", 4),
        )
        update = "L" + S + "ErgoValidationSettingsUpdate;"
        self.params = f(
            S + "Parameters",
            "<init>",
            "(I" + maptype + update + ")V",
            f(p, "height", "()I"),
            updated,
            f(p, "proposedUpdate", "()" + update),
        )
        chain = "L" + S + "ChainSettings;"
        empty = f(
            j.obj(STATE),
            "empty",
            "(" + chain + PARAM + ")L" + STATE + ";",
            f(settings, "chainSettings", "()" + chain),
            self.params,
        )
        self.state = f(empty, "simplifiedUpcoming", "()L" + E + "nodeView/state/UpcomingStateContext;")
        self.verifier = f(VER, "<init>", "(" + BC + ")V", self.params)
        policy = f(settings, "nodeSettings", "()L" + S + "NodeConfigurationSettings;")
        self.limits = dict(
            max_transaction_bytes=f(policy, "maxTransactionSize", "()I"),
            max_transaction_cost=f(policy, "maxTransactionCost", "()I"),
            max_block_bytes=f(p, "maxBlockSize", "()I"),
            max_block_cost=f(p, "maxBlockCost", "()I"),
        )
        maxprop = f(j.obj("sigma/data/SigmaConstants$MaxPropositionBytes"), "value", "()" + OBJ)
        self.limits.update(
            max_proposition_bytes=f(maxprop, "intValue", "()I"),
            max_box_bytes=f(j.obj(E + "ErgoBox"), "MaxBoxSize", "()I"),
        )
        self.serializer = j.obj(T + "Serializer")
        self.ext_serializer = j.obj("sigma/interpreter/ContextExtension$serializer")
        self.decoder = f(T, "ergoLikeContextDecoder", "()Lio/circe/Decoder;")
        self.parser = j.obj("io/circe/parser/package")
        self.empty = self.vector([])

    def at_height(self, height):
        # Copy the jar's own synthetic upcoming state. Keep the interpreter's
        # HEIGHT and the stateful validator's HEIGHT identical for every run.
        f = self.j.call
        ph = "L" + E + "modifiers/history/PreHeader;"
        old = f(self.state, "copy$default$3", "()" + ph)

        def defaults(obj, types):
            return [f(obj, "copy$default$" + str(i), "()" + t) for i, t in enumerate(types, 1)]

        types = ["B", "Ljava/lang/String;", "J", "J", "I", "[B", "Lsigma/crypto/Platform$Ecp;"]
        fields = defaults(old, types)
        fields[4] = height
        header = f(old, "copy", "(" + "".join(types) + ")L" + E + "modifiers/history/CPreHeader;", *fields)
        assert f(header, "height", "()I") == height
        types = [
            "Lscala/collection/Seq;",
            "Lscala/Option;",
            ph,
            "[B",
            PARAM,
            "L" + S + "ErgoValidationSettings;",
            "L" + E + "nodeView/state/VotingData;",
        ]
        fields = defaults(self.state, types)
        fields[2] = header
        chain = "L" + S + "ChainSettings;"
        return f(
            self.state,
            "copy",
            "(" + "".join(types) + chain + ")L" + E + "nodeView/state/UpcomingStateContext;",
            *fields,
            f(self.state, "chainSettings", "()" + chain),
        )

    def vector(self, items):
        f = self.j.call
        vb = "scala/collection/immutable/VectorBuilder"
        builder = f(vb, "<init>")
        for item in items:
            f(builder, "$plus$eq", "(" + OBJ + ")L" + vb + ";", item)
        return f(builder, "result", "()Lscala/collection/immutable/Vector;")

    def sign(self, data, witnesses, reject=None):
        with self.j.frame():
            return self._run(data, witnesses, reject)

    def _run(self, data, witnesses, reject):
        j = self.j
        f = j.call

        def get(x):
            return f(x, "get", "()" + OBJ)

        def length(x):
            return j.checked(171, JInt, (P,), x)

        def nth(x, i):
            return f(x, "apply", "(I)" + OBJ, i)

        def attr(o, name, t):
            return f(o, name, "()" + t)

        def encode(serializer, x):
            return f(serializer, "toBytes", "(" + OBJ + ")[B", x)

        ctx = get(
            f(
                f(
                    self.parser,
                    "decode",
                    "(Ljava/lang/String;Lio/circe/Decoder;)Lscala/util/Either;",
                    j.string(json.dumps(data)),
                    self.decoder,
                ),
                "right",
                "()Lscala/util/Either$RightProjection;",
            )
        )
        tx = attr(ctx, "spendingTransaction", STX)
        msg = attr(tx, "messageToSign", "[B")
        boxes = attr(ctx, "boxesToSpend", SEQ)
        db = attr(ctx, "dataBoxes", SEQ)
        pre = ["Lsigma/data/AvlTreeData;", "Lsigma/Coll;", "Lsigma/PreHeader;", SEQ, SEQ]
        first = [attr(ctx, n, t) for n, t in zip(("lastBlockUtxoRoot", "headers", "preHeader"), pre)] + [
            db,
            boxes,
        ]
        vs = "Lsigma/validation/SigmaValidationSettings;"
        settings = attr(ctx, "validationSettings", vs)

        def context(i, current):
            proof = attr(nth(attr(current, "inputs", SEQ), i), "spendingProof", PR)
            ext = attr(proof, "extension", EXT)
            cxt = f(
                E + "ErgoLikeContext",
                "<init>",
                "(" + "".join(pre) + STX + "I" + EXT + vs + "JJB)V",
                *first,
                current,
                i,
                ext,
                settings,
                self.limits["max_block_cost"],
                0,
                3,
            )
            return cxt, attr(nth(boxes, i), "ergoTree", "Lsigma/ast/ErgoTree;"), proof, ext

        def prove(i):
            ctxi, tree, _, _ = context(i, tx)

            def witness(w):
                big = f(
                    "java/math/BigInteger", "<init>", "(Ljava/lang/String;I)V", j.string(format(w, "x")), 16
                )
                return f(
                    "sigmastate/crypto/DLogProtocol$DLogProverInput",
                    "<init>",
                    "(Ljava/math/BigInteger;)V",
                    big,
                )

            secrets = self.vector(witness(w) for w in witnesses[i])
            prover = f(
                E + "sdk/AppkitProvingInterpreter",
                "<init>",
                "(" + SEQ * 3 + BC + ")V",
                self.empty,
                secrets,
                self.empty,
                self.params,
            )
            return f(prover, "prove", "(" + TREE_CTX + "[B)" + TRY, tree, ctxi, msg)

        if reject is not None:
            assert f(prove(reject), "isFailure", "()Z")
            return {"input": reject, "prover_rejected": True}
        indices = range(len(witnesses))
        ins = self.vector(
            f(E + "Input", "<init>", "([B" + PR + ")V", attr(nth(boxes, i), "id", "[B"), get(prove(i)))
            for i in indices
        )
        signed = f(
            T,
            "<init>",
            "(" + SEQ * 3 + "Lscala/Option;)V",
            ins,
            attr(tx, "dataInputs", SEQ),
            attr(tx, "outputCandidates", SEQ),
            self.none,
        )
        wire = encode(self.serializer, signed)
        decoded = f(self.serializer, "parseBytes", "([B)" + OBJ, wire)
        assert f("java/util/Arrays", "equals", "([B[B)Z", wire, encode(self.serializer, decoded))
        assert f("java/util/Arrays", "equals", "([B[B)Z", msg, attr(decoded, "messageToSign", "[B"))
        stateless = attr(decoded, "statelessValidity", TRY)
        get(stateless)
        reductions, verified, proofs, extensions = [], [], [], []
        for i in indices:
            ci, tree, proof, ext = context(i, decoded)
            red = f(
                self.verifier,
                "fullReduction",
                "(" + TREE_CTX + ")Lsigmastate/interpreter/Interpreter$ReductionResult;",
                tree,
                ci,
            )
            reductions.append(attr(red, "cost", "J"))
            check = get(f(self.verifier, "verify", "(" + TREE_CTX + PR + "[B)" + TRY, tree, ci, proof, msg))
            assert attr(attr(check, "_1", OBJ), "booleanValue", "Z")
            verified.append(attr(attr(check, "_2", OBJ), "longValue", "J"))
            proofs.append(length(attr(proof, "proof", "[B")))
            extensions.append(length(encode(self.ext_serializer, ext)))
        total = get(
            f(
                decoded,
                "statefulValidity",
                "(" + SEQ * 2 + "L" + STATE + ";JL" + VER + ";)" + TRY,
                boxes,
                db,
                self.at_height(data["preHeader"]["height"]),
                0,
                self.verifier,
            )
        )
        outputs = attr(decoded, "outputs", SEQ)
        raw = (c.c_byte * length(wire))()
        j.checked(200, None, (P, JInt, JInt, P), wire, 0, length(wire), c.cast(raw, P))
        return dict(
            _wire=bytes(raw),
            transaction_bytes=length(wire),
            unsigned_bytes=length(msg),
            input_box_bytes=[length(attr(nth(boxes, i), "bytes", "[B")) for i in indices],
            proof_bytes=proofs,
            extension_bytes=extensions,
            output_box_bytes=[length(attr(nth(outputs, i), "bytes", "[B")) for i in indices],
            reduction_costs=reductions,
            cycle_jit=sum(reductions[:-1]),
            verified_costs=verified,
            stateful_cost=attr(total, "longValue", "J"),
            stateless=True,
            stateful=True,
            all_inputs_verified=True,
            message_roundtrip=True,
        )


def http(method, path, payload=None, timeout=45):
    con = HTTPConnection("127.0.0.1", 19072, timeout=timeout)
    try:
        con.request(
            method,
            path,
            json.dumps(payload) if payload is not None else None,
            {"api_key": v.API_KEY, "Content-Type": "application/json"},
        )
        res = con.getresponse()
        raw = res.read().decode("utf8")
        try:
            return res.status, json.loads(raw)
        except ValueError:
            return res.status, raw
    except OSError as e:
        return 0, str(e)
    finally:
        con.close()


@contextmanager
def offline(tp):
    assert (v.API_PORT, v.P2P_PORT) == (19072, 19052)
    for port in (19072, 19052):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
    (tp / "data").mkdir()
    conf = tp / "offline.conf"
    conf.write_text(
        f"""
ergo {{
  directory = "{(tp / "data").as_posix()}"
  node {{
    mining = false
    offlineGeneration = true
    useExternalMiner = false
  }}
}}
scorex {{
  network {{
    bindAddress = "127.0.0.1:19052"
    knownPeers = []
    upnpEnabled = false
    maxConnections = 0
  }}
  restApi {{
    bindAddress = "127.0.0.1:19072"
    apiKeyHash = "{blake2b256(v.API_KEY.encode()).hex()}"
  }}
}}""",
        encoding="utf8",
    )
    trace = (tp / "startup.log").open("wb")
    proc = subprocess.Popen(
        [
            "java",
            "-Xmx1G",
            "-XX:-UsePerfData",
            f"-Djava.io.tmpdir={tp}",
            f"-Duser.home={tp}",
            "-jar",
            str(JAR),
            "--mainnet",
            "-c",
            str(conf),
        ],
        cwd=tp,
        stdout=trace,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                log = tp / "startup.log"
                raise RuntimeError(
                    log.read_text(errors="replace")[-3500:] if log.exists() else "node exited"
                )
            status, info = http("GET", "/info", timeout=2)
            if status == 200:
                break
            time.sleep(0.3)
        assert status == 200 and info["appVersion"] == "6.0.8"
        status, peers = http("GET", "/peers/connected")
        assert status == 200 and peers == [], (status, peers)
        yield info["appVersion"], tp
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        trace.close()


def reduce_vm(src, ctx, i):
    run = dict(
        ctx, selfIndex=i, extension=ctx["spendingTransaction"]["inputs"][i]["spendingProof"]["extension"]
    )
    status, res = http(
        "POST",
        "/script/executeWithContext",
        dict(script=src, treeVersion=1, env={}, namedConstants={}, context=run),
    )
    if status != 200:
        raise ValueError(str(res)[:1100])
    return res["value"], int(res["cost"])


def digest(s):
    return blake2b256(s.encode())


def scalar(label):
    return int.from_bytes(digest(label), "big") % (N - 1) + 1


def commit(x, r):
    return fast_pedersen_commit(x, r)[0]


def pub(r):
    return commit(0, r)


def p2pk(r):
    return p2pk_ergo_tree_hex(pub(r))


AUTH = digest("valun-v18-syndicate-auth-token-id").hex()
TYPICAL = (1_942_000, 1_500_000, 1000)
MAXIMUM = (MAT, COL, FLOOR)
SPONSOR_KEYS = [scalar("w2/sponsor/" + str(i)) for i in range(3)]
P2PK = p2pk(SPONSOR_KEYS[0])
THRESHOLD = "0008980203" + "".join("cd" + pub(s).hex() for s in SPONSOR_KEYS)


def box(tree, label, i, value, regs=None, height=1, token=False):
    return make_ergo_box(
        value=value,
        ergo_tree_hex=tree,
        creation_height=height,
        assets=[dict(tokenId=AUTH, amount=1)] if token else [],
        registers=regs,
        tx_id_hex=digest(label).hex(),
        index=i,
    )


def context(
    ins,
    outs,
    exts,
    wit,
    *,
    height=1,
    threshold=False,
    fee=1_000_000,
    sponsor_ext=None,
    fee_regs=None,
    sponsor_tree=None,
):
    k = len(ins)
    sp = sponsor_tree or (THRESHOLD if threshold else P2PK)
    inputs = ins + [box(sp, "sponsor/" + ins[0]["boxId"], k, fee, height=height)]
    outputs = outs + [box(ERGO_MINER_FEE_TREE_HEX, "outputs", k, fee, fee_regs, height)]
    ctx = make_ergo_like_context(height=height, boxes_to_spend=inputs, outputs=outputs, extension=exts[0])
    ctx["preHeader"]["version"] = 4
    ctx["scriptVersion"] = 3
    for inp, ext in zip(ctx["spendingTransaction"]["inputs"], exts + [sponsor_ext or {}], strict=True):
        inp["spendingProof"]["extension"] = ext
    assert sum(b["value"] for b in inputs) == sum(b["value"] for b in outputs)
    return ctx, wit + [SPONSOR_KEYS[: 2 if threshold else 1]]


def fixture(tree, real=8, k=8, *, info=TYPICAL, height=1, broken="", **options):
    """Exercise the production splicer and assembler, then perturb selected fields."""
    d = max(300_000, info[2])
    edges = [
        Obligation(i, (i + 1) % real, d + i * 500_000 if i < real - 1 else U64, i) for i in range(real)
    ]
    # K=3,9 fixtures change the actual number of bills around a valid bucket.
    if broken == "underflow":
        # Submitted face delta-1, proposed residual uint64 max (machine wrap).
        edges[1] = Obligation(1, 2, U64, 1)
    lots = pad_cycle_to_k8(edges, d) if k == 8 else tuple(map(Lot, edges))
    plan = build_roll_witness(lots, d, max(info[2], 1000))
    assert verify_base16_shuffle_witness(plan.shuffle)
    label = f"v182/{k}/{real}/{info}"

    def role(t, i, r):
        return scalar(f"{label}/right/{t}/{i}/{r}")

    def reg(t, i, lot):
        hashes = [digest(f"{label}/dest/{t}/{i}/{r}") for r in range(2)]
        if broken == "equal" and i == 1 and not t:
            hashes[0] = hashes[1]
        ids = list(lot.r9)
        if i == 1 and ((t and broken in ("A", "B", "T")) or (not t and broken == "open")):
            idx = 0 if broken == "open" else "ABT".index(broken)
            ids[idx] = v.encode_point(v._point_add(v.decode_point(ids[idx]), v.H_POINT))
        amount = lot.edge.amount
        if broken == "underflow" and t and i == plan.shuffle.slots[1]:
            amount = U64
        if not t and i == 1:
            if broken == "inflated":
                amount -= 1
            if broken == "underflow":
                amount = d - 1
        debtor = pub(role(t, i, 0))
        if i == 0 and broken == ("identity_r4_out" if t else "identity_r4_in"):
            debtor = bytes(33)
        return dict(
            R4=blob(debtor + pub(role(t, i, 1))),
            R5=point(commit(amount, lot.masks[3])),
            R6=blob(b"".join(digest(f"{label}/handle/{t}/{i}/{r}") for r in range(2))),
            R7=sigma_coll_long(info),
            R8=blob(b"".join(hashes)),
            R9=points(ids),
        )

    ins = [
        box(tree, label + f"/origin/{i}", i, info[1], reg(0, i, lot), height, True)
        for i, lot in enumerate(lots)
    ]
    outs = [
        box(tree, "outputs", j, info[1], reg(1, j, lot), height, True) for j, lot in enumerate(plan.outputs)
    ]
    wit = [[role(0, i, 0), role(0, i, 1), *keys] for i, keys in enumerate(plan.secrets)]
    exts = list(plan.extensions)
    if broken == "underflow":
        j = plan.shuffle.slots[1]
        digits, masks = quaternary_witness(U64, plan.outputs[j].masks[3])
        exts[j]["4"] = points(digits)
        wit[j].extend(masks)
    if broken == "duplicate":
        picks = list(plan.shuffle.picks)
        picks[0] = commit(16 ** plan.shuffle.slots[1], plan.shuffle.masks[0])
        exts[0]["3"] = points(picks)
    if broken == "digit4":
        # A compensated carry keeps reconstruction unchanged.
        raw = bytes.fromhex(exts[1]["4"])[2:]
        digits = [raw[i : i + 33] for i in range(0, len(raw), 33)]
        for p, dx in [(-2, -1), (-1, 4)]:
            digits[p] = v.encode_point(
                v._point_add(v.decode_point(digits[p]), v._point_mul(dx % N, v.H_POINT))
            )
        exts[1]["4"] = points(digits)
    if k == 3:
        for rows in (ins, outs, wit, exts):
            rows.pop()
    if k == 9:
        ins.append(box(tree, "ninth", 8, info[1], reg(0, 8, lots[0]), height, True))
        outs.append(box(tree, "outputs", 8, info[1], reg(1, 8, plan.outputs[0]), height, True))
        wit.append(wit[-1])
        exts.append(dict(exts[-1], **{"1": sigma_int(8)}))
    return context(ins, outs, exts, wit, height=height, **options), dict(
        real=real,
        covers=k - real,
        edges=[(x.edge.debtor, x.edge.creditor) for x in lots],
        delta=d,
        residuals=[x.edge.amount - d for x in lots],
    )


def close(tree, *, equal=False, mode="claim", height=1, info=(1, 1_500_000, 1000), amount=1):
    deb, cred, mask = [scalar("w2/close/" + s) for s in ("d", "c", "mask")]
    cr = p2pk(scalar("w2/claim"))
    dr = cr if equal else p2pk(scalar("w2/return"))
    reg = dict(
        R4=blob(pub(deb) + pub(cred)),
        R5=point(commit(amount, mask)),
        R6=blob(digest("bill") + digest("terms")),
        R7=sigma_coll_long(info),
        R8=blob(blake2b256(bytes.fromhex(dr)) + blake2b256(bytes.fromhex(cr))),
        R9=points([commit(i, scalar(f"w2/mature/{i}")) for i in (1, 2, 3)]),
    )
    ext = {"0": sigma_byte(1)}
    if mode in ("claim", "joint"):
        wit = [cred]
        digits, masks = quaternary_witness(max(amount - 1, 0), mask)
        ext["4"] = points(digits)
        wit.extend(masks)
        if mode == "joint":
            wit.append(deb)
    else:
        wit = {"deb": [deb], "coop": [deb, cred], "zero": [deb, mask]}[mode]
    source = box(tree, "mature", 0, info[1], reg, 1, True)
    pay = box(cr if mode in ("claim", "joint") else dr, "close", 0, info[1], height=height)
    return context([source], [pay], [ext], [wit], height=height)


def ext_of(c, i):
    return c["spendingTransaction"]["inputs"][i]["spendingProof"]["extension"]


def width(x):
    return len(vlq_encode(x))


def covenant_proof(k):
    # k+1 ranges, 3 local leaves per bill, k k-way ORs of five-leaf ANDs.
    return 6400 * (k + 1) + 96 * k + 184 * k * k


def covenant_ext(k):
    return 1066 * k + 35 + (3 + 33 * k) + 1059


def wire_model(k, tree_bytes, r7_bytes, value_bytes, height_bytes, sponsor_proof, fee_bytes, extra_ext=0):
    # k=4,8,9. All counts, register vector lengths and token dictionary indices
    # fit one byte. Full box bytes include the 33-byte generating reference.
    proofs = [covenant_proof(k) - 6520 * (k - 1)] + [6520] * (k - 1) + [sponsor_proof]
    regs = 68 + 34 + 66 + r7_bytes + 66 + 101
    bill = value_bytes + tree_bytes + height_bytes + 3 + 1 + regs
    parts = dict(
        counts_and_dictionary=4 + 32,
        input_ids=32 * (k + 1),
        proof_lengths=sum(width(x) for x in proofs),
        proofs=sum(proofs),
        extensions=covenant_ext(k) + 1 + extra_ext,
        bill_candidates=k * bill,
        fee_candidate=fee_bytes,
    )
    return dict(
        parts=parts,
        total=sum(parts.values()),
        proofs=proofs,
        box_bytes=[bill + 31 + 33] * k + [fee_bytes + 33],
    )


def measure(signer, ctx, keys, name, *, canonical=True):
    row = signer.sign(ctx, keys)
    raw = row.pop("_wire")
    assert row["transaction_bytes"] == len(raw)
    try:
        assert signed_size_gate(raw) == len(raw)
        accepted = True
    except V182WireLimitError as exc:
        if canonical:
            raise
        row["gate_error"] = str(exc)
        accepted = False
    assert accepted == canonical
    row.update(gate_accepted=accepted, headroom=CAP - len(raw))
    k = len(keys) - 1
    outputs = ctx["spendingTransaction"]["outputs"]
    first, fee = outputs[0], outputs[-1]
    assert row["stateful_cost"] < min(
        signer.limits["max_block_cost"], signer.limits["max_transaction_cost"]
    )
    assert max(row["output_box_bytes"]) <= signer.limits["max_box_bytes"]
    assert row["unsigned_bytes"] + sum(row["proof_bytes"]) + sum(
        width(p) - 1 for p in row["proof_bytes"]
    ) == len(raw)
    row["height"] = ctx["preHeader"]["height"]
    row["wire_roundtrip"] = True
    if k > 1:
        assert not ctx["dataBoxes"]
        assert all(
            x["assets"] == [dict(tokenId=AUTH, amount=1)] for x in ctx["boxesToSpend"][:k] + outputs[:k]
        )
        assert all(len(x["additionalRegisters"]) == 6 for x in outputs[:k])
        sp = ctx["boxesToSpend"][-1]["ergoTree"]
        assert sp in (P2PK, THRESHOLD)
        proof = 56 if sp == P2PK else 144
        ext = [ext_of(ctx, i) for i in range(k + 1)]
        lengths = [1 + sum(1 + len(bytes.fromhex(t)) for t in e.values()) for e in ext]
        assert lengths == row["extension_bytes"]
        r7 = len(bytes.fromhex(first["additionalRegisters"]["R7"]))
        value, h = width(first["value"]), width(first["creationHeight"])
        fee_size = (
            width(fee["value"])
            + len(bytes.fromhex(fee["ergoTree"]))
            + width(fee["creationHeight"])
            + 2
            + sum(len(bytes.fromhex(x)) for x in fee["additionalRegisters"].values())
        )
        excess = sum(lengths) - covenant_ext(k) - 1
        model = wire_model(k, len(bytes.fromhex(first["ergoTree"])), r7, value, h, proof, fee_size, excess)
        assert model["total"] == len(raw) and model["proofs"] == row["proof_bytes"]
        assert model["box_bytes"] == row["output_box_bytes"]
        assert (excess == 0) == canonical
        if canonical:
            assert set(ext[0]) == set("012345") and not ext[-1]
            assert all(set(e) == set("014") for e in ext[1:-1])
            assert lengths == [2163 + 33 * k] + [1066] * (k - 1) + [1]
        row.update(
            k=k,
            canonical_extensions=canonical,
            extra_extension_bytes=excess,
            sponsor="p2pk" if sp == P2PK else "2-of-3",
            components=model["parts"],
            r7_bytes=r7,
            value_bytes=value,
            creation_height_bytes=h,
        )
    print(name, len(raw), row["stateful_cost"], flush=True)
    return row


def net_check(meta):
    edges, real = meta["edges"], meta["real"]
    k = len(edges)
    assert k == 8

    # Every principal's signed net face is invariant, including nonzero covers.
    def net(values):
        return [
            sum(x * (int(b == u) - int(a == u)) for (a, b), x in zip(edges, values, strict=True))
            for u in range(real)
        ]

    after = net(meta["residuals"])
    before = net([x + meta["delta"] for x in meta["residuals"]])
    assert before == after
    assert len({a for a, b in edges if a == b}) == min(real, k - real)
    assert all(x > 0 for (a, b), x in zip(edges, meta["residuals"], strict=True) if a == b)
    return dict(before=before, after=after)


def profile_padding(signer, tree):
    rows = {}
    for real in (8, 2, 3, 4, 5, 6, 7):
        (ctx, wit), meta = fixture(tree, real)
        row = measure(signer, ctx, wit, f"real{real}")
        # Distinctness across old and new points is public, including cover lots.
        regs = [
            b["additionalRegisters"]
            for b in ctx["boxesToSpend"][:-1] + ctx["spendingTransaction"]["outputs"][:-1]
        ]

        def split(r, tag, step):
            payload = bytes.fromhex(r[tag])[2:]
            return [payload[i : i + step] for i in range(0, len(payload), step)]

        keys = [x for r in regs for x in split(r, "R4", 33)]
        marks = [x for r in regs for tag in ("R6", "R8") for x in split(r, tag, 32)]
        hidden = [x for r in regs for x in split(r, "R9", 33) + [bytes.fromhex(r["R5"])[1:]]]
        assert len(set(keys)) == 32 and len(set(marks)) == len(set(hidden)) == 64
        row.update(real=real, covers=8 - real, net=net_check(meta), distinct=[32, 64, 64])
        rows[str(real)] = row
        for field in (
            "transaction_bytes",
            "proof_bytes",
            "extension_bytes",
            "input_box_bytes",
            "output_box_bytes",
            "cycle_jit",
            "stateful_cost",
            "verified_costs",
        ):
            assert row[field] == rows["8"][field], (real, field)
    return rows


def branch_tests(signer, src, tree):
    rows = {}

    def exercise(name, *, expect="pass", ors=None, **kw):
        ctx, wit = close(tree, **kw)
        prop, cost = reduce_vm(src, ctx, 0)
        count = v.count_cor_nodes(prop)
        if ors is not None:
            assert count == ors, (name, count)
        if expect == "pass":
            row = measure(signer, ctx, wit, name)
            assert row["cycle_jit"] == cost
        else:
            row = signer.sign(ctx, wit, reject=0)
            if expect == "false":
                assert v.assert_sigma_prop_exact(prop, expect_trivial=False), name
                row.update(reduced_false=True)
            else:
                assert count > 0
        row.update(
            api_cost=cost,
            cor_nodes=count,
            parameters=kw,
        )
        rows[name] = row

    exercise("v2_equal_creditor", equal=True, expect="false")
    exercise("v2_equal_joint", equal=True, mode="joint", expect="false")
    exercise("v2_mature_creditor", ors=96)
    exercise("v2_mature_max", amount=U64, ors=96)
    exercise("v2_early_creditor", info=(2, 1_500_000, 1000), expect="false")
    exercise("v2_zero_creditor", amount=0, expect="false")
    exercise("v2_zero_debtor", amount=0, mode="zero", ors=1)
    exercise("v2_positive_opening", mode="zero", expect="missing", ors=1)
    exercise("v2_joint", mode="coop", ors=1)
    exercise("v2_grace_minus_one", height=2160, mode="deb", expect="missing", ors=1)
    exercise("v2_grace", height=2161, mode="deb", ors=0)
    exercise("v2_latest_grace", height=MAT + 2160, info=(MAT, 1_000_000, 0), mode="deb", ors=0)
    for name, info in {
        "maturity_zero": (0, 1_500_000, 1000),
        "maturity_high": (MAT + 1, 1_500_000, 1000),
        "collateral_low": (1, 999_999, 1000),
        "floor_negative": (1, 1_500_000, -1),
        "floor_high": (1, 1_500_000, FLOOR + 1),
    }.items():
        exercise(name, info=info, expect="false")
    for name, change in (
        ("wrong_destination", {"ergoTree": P2PK}),
        ("close_shortfall", {"value": 1_499_999}),
        ("close_token_retained", {"assets": [dict(tokenId=AUTH, amount=1)]}),
    ):
        ctx, wit = close(tree)
        ctx["spendingTransaction"]["outputs"][0].update(change)
        prop, cost = reduce_vm(src, ctx, 0)
        assert v.assert_sigma_prop_exact(prop, expect_trivial=False)
        rows[name] = dict(**signer.sign(ctx, wit, reject=0), api_cost=cost, reduced_false=True)
    return rows


def negative_tests(signer, src, tree):
    rejected = {}

    def deny(name, pair, index=0, trivial=True):
        ctx, wit = pair
        prop, cost = reduce_vm(src, ctx, index)
        if trivial:
            assert v.assert_sigma_prop_exact(prop, expect_trivial=False), name
        else:
            assert v.count_cor_nodes(prop) > 0
        result = signer.sign(ctx, wit, reject=index)
        rejected[name] = dict(**result, api_cost=cost, reduced_false=trivial)

    def small(**kw):
        return fixture(tree, 4, 4, **kw)[0]

    ctx, wit = small()
    deny("equal_dest_local_action0", fixture(tree, 2, broken="equal")[0], 1)
    deny("equal_dest_fresh_action0", fixture(tree, 2, broken="equal")[0])
    deny("k9_production", fixture(tree, 8, 9)[0])
    deny("k3_production", fixture(tree, 4, 3)[0])
    deny("identity_r4_out", small(broken="identity_r4_out"))
    deny("identity_r4_in", small(broken="identity_r4_in"))
    deny("duplicate_selector", small(broken="duplicate"))
    data = copy.deepcopy(ctx)
    ext_of(data, 0)["3"] = points([pub(999 + i) for i in range(4)])
    deny("bad_selector_sum", (data, wit))
    deny("matured_roll", small(info=(1, 1_500_000, 1000)))
    deny("roll_floor_999", small(info=(2, 1_500_000, 999)))
    deny("oversize_fee", small(fee=FEE + 1))
    deny("fee_register_limit", small(fee_regs={"R4": blob(bytes(5))}))
    # A genuine 1-of-3 serialized SigmaProp has the same length as 2-of-3.
    deny("unapproved_sponsor", small(sponsor_tree=THRESHOLD.replace("00089802", "00089801", 1)))
    data = copy.deepcopy(ctx)
    datum = box(P2PK, "datum", 0, 1_000_000)
    data["dataBoxes"] = [datum]
    data["spendingTransaction"]["dataInputs"] = [dict(boxId=datum["boxId"])]
    deny("data_inputs", (data, wit))
    for name in ("A", "B", "T", "open", "inflated", "underflow", "digit4"):
        deny(name, small(broken=name), int(name == "digit4"), False)
    for reg in ("R4", "R5", "R6", "R8", "R9"):
        data = copy.deepcopy(ctx)
        data["spendingTransaction"]["outputs"][1]["additionalRegisters"][reg] = ctx["boxesToSpend"][2][
            "additionalRegisters"
        ][reg]
        deny("reused_" + reg, (data, wit))
    for name, field, value in (
        ("token_burn", "assets", []),
        ("wrong_tree", "ergoTree", P2PK),
        ("shortfall", "value", 1_499_999),
    ):
        data = copy.deepcopy(ctx)
        data["spendingTransaction"]["outputs"][1][field] = value
        deny(name, (data, wit), 1)
    for name, idx in (("missing_debtor", 0), ("missing_creditor", 1)):
        w = copy.deepcopy(wit)
        del w[1][idx]
        deny(name, (ctx, w), 1, False)
    for name, index, key, replacement in (
        ("floor_reconstruction", 0, "5", points([pub(777)] * 32)),
        ("short_digits", 1, "4", points([pub(777)] * 31)),
        ("unexpected_action", 0, "0", sigma_byte(2)),
        ("misindexed", 1, "1", sigma_int(2)),
    ):
        data = copy.deepcopy(ctx)
        ext_of(data, index)[key] = replacement
        deny(name, (data, wit), index)
    print("Action 0 negative controls", len(rejected), flush=True)
    return rejected


def stress_box(tree, sample):
    # Independent field widths. Long.MaxValue collateral cannot fund eight
    # bills in one transaction. This probes serialization only.
    regs = dict(sample["additionalRegisters"], R7=sigma_coll_long((MAT, LONG, FLOOR)))
    kwargs = dict(
        value=LONG,
        ergo_tree_hex=tree,
        creation_height=HIGH,
        assets=sample["assets"],
        registers=regs,
        index=32767,
    )
    bill = make_ergo_box(**kwargs)
    size = len(serialize_ergo_box(**kwargs))
    ctx = make_ergo_like_context(height=HIGH, boxes_to_spend=[bill], outputs=[bill])
    probe = f"{{ sigmaProp(SELF.bytes.size == {size} && SELF.propositionBytes.size == 1822) }}"
    prop, cost = reduce_vm(probe, ctx, 0)
    assert v.assert_sigma_prop_exact(prop, expect_trivial=True) and size == 2267
    return dict(full_box_bytes=size, index=32767, height=HIGH, api_cost=cost)


def verify(version, signer):
    src = SOURCE.read_text(encoding="ascii")
    meta = v.compile_script(src)
    del meta["p2s_address"]
    assert meta["ergo_tree_blake2b256"] == V182_TREE_HASH and meta["ergo_tree_bytes"] == 1822
    assert signer.limits["max_transaction_bytes"] == CAP
    tree = meta["ergo_tree_hex"]
    wide = dict(info=MAXIMUM, fee=FEE, height=HIGH)
    high, keys = fixture(tree, threshold=True, **wide)[0]
    stress = stress_box(tree, high["boxesToSpend"][0])
    assert stress["full_box_bytes"] <= signer.limits["max_box_bytes"] == 4096
    wire = {
        "max_threshold": measure(signer, high, keys, "max_threshold"),
        "max_p2pk": measure(signer, *fixture(tree, **wide)[0], "max_p2pk"),
        "k4_control": measure(signer, *fixture(tree, 4, 4)[0], "k4_control"),
        "padded": profile_padding(signer, tree),
    }
    assert wire["max_p2pk"]["transaction_bytes"] == 98147 < CAP
    assert wire["max_threshold"]["transaction_bytes"] == 98236 < CAP
    assert wire["padded"]["8"]["transaction_bytes"] == 97959
    # One key, one collection type byte and a one-byte length precede the payload.
    over_payload = wire["max_threshold"]["headroom"] + 1 - 3
    assert 0 < over_payload < 128
    for name, idx, n in (("one_over_relay", -1, over_payload), ("unused_sponsor", -1, 1), ("unused_bill", 1, 1)):
        ctx = copy.deepcopy(high)
        ext_of(ctx, idx)["10"] = blob(bytes(n))
        wire[name] = measure(signer, ctx, keys, name, canonical=False)
    assert wire["one_over_relay"]["transaction_bytes"] == CAP + 1
    assert wire["unused_sponsor"]["transaction_bytes"] < CAP
    assert wire["unused_bill"]["transaction_bytes"] < CAP
    ctx, keys = close(tree, mode="zero", amount=0)
    ext_of(ctx, 0)["4"] = points([pub(1)] * 32)
    wire["unused_close_range"] = measure(signer, ctx, keys, "unused_close_range", canonical=False)
    closes = branch_tests(signer, src, tree)
    rejected = negative_tests(signer, src, tree)
    bad_closes = sum(bool(row.get("prover_rejected")) for row in closes.values())
    assert len(rejected) >= 35 and bad_closes >= 14
    # Count each signed canonical transaction or hostile reduction once.
    # Consensus-valid assembly rejections are reported separately.
    positive = 3 + len(wire["padded"]) + len(closes) - bad_closes
    hostile = len(rejected) + bad_closes
    return dict(
        schema="valun-v182-zk-shuffle-vm/1",
        compiler=f"ergo-{version}.jar",
        jar_sha256=hashlib.sha256(JAR.read_bytes()).hexdigest(),
        offline=True,
        tree_version=1,
        block_version=4,
        script_version=3,
        ports=[v.API_PORT, v.P2P_PORT],
        peers=0,
        limits=signer.limits,
        cases_passed=positive + hostile,
        cases_total=positive + hostile,
        positive_cases=positive,
        adversarial_rejections=hostile,
        action0_rejections=len(rejected),
        action1_rejections=bad_closes,
        wire_gate_rejections=4,
        jni_signed_wire=wire,
        stress=stress,
        worst_case_serialized_box_bytes=stress["full_box_bytes"],
        action0_negative=rejected,
        action1=closes,
        **meta,
    )


def main():
    if not __debug__:
        raise RuntimeError("Verification requires Python assertions")
    assert v.verify_nums_h()
    with tempfile.TemporaryDirectory(prefix="valun-v182-") as tmp:
        tp = Path(tmp)
        with offline(tp) as (version, _):
            previous = Path.cwd()
            try:
                os.chdir(tp)
                with java(JAR, tp) as j:
                    results = verify(version, Signer(j))
            finally:
                os.chdir(previous)
    for port in results["ports"]:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
    data = (json.dumps(results, indent=2, sort_keys=True) + "\n").encode("ascii")
    for base in (HERE, ROOT / "valun_core" / "package_data"):
        (base / V182_VM_PROOFS_FILENAME).write_bytes(data)
    print(results["cases_passed"], "VM cases passed. Both ports released.")


if __name__ == "__main__":
    main()
