"""Execute & Verify 4 Chained Live Ergo Mainnet V15 Zero-Knowledge Protocol State Transitions:

  TX #1 (Path 3 — Native Ergo L1 Chaum-Pedersen `proveDHTuple` Selective-Disclosure Proof):
    Spends Block #1,937,802 V15 Shielded Bill #1 (`7977a774...`, 0.010 ERG) using ONLY its
    Zcash-style Read-Only Viewing Key (`view_sk` inside WSL `0600`) — ZERO spend key touched,
    ZERO `view_sk` exposed on-chain — verified natively by Ergo Mainnet miners!

  TX #2 (Mint V15 Shielded Dark-Pool Bill #2):
    Locks 0.003 ERG hiding `0.100 ERG` (`100,000,000 nanoERG`) inside `R6` Pedersen `C`,
    with a 4-member Acceptance House anonymity ring in `R7` and fresh DH stealth key in `R5`.

  TX #3 (Path 2 — Native Ergo L1 Anonymous `1-of-4` Acceptance House CDS Sigma Ring Factoring):
    Spends Bill #2 via `proveDlog(h0) || proveDlog(h1) || proveDlog(h2) || proveDlog(h3)`,
    rotating the stealth beneficiary key (`R5' != R5`) while hiding WHICH of the 4 houses signed!

  TX #4 (Path 0 — Native Ergo L1 Zero-Knowledge Confidential Pedersen Split):
    Spends Factored Bill #2 via `C_in == C_out0 * C_out1 * deltaR && proveDlog(deltaR)`,
    splitting hidden `0.100 ERG` into TWO fresh unlinkable stealth boxes hiding `0.060 ERG` and
    `0.040 ERG` with ZERO plaintext amounts on Ergo Mainnet, accompanied by statelessly verified
    V16 64-bit Zero-Knowledge Range Proofs (`0 <= v < 2^64`) on BOTH live Mainnet child commitments!

Security Guarantees:
  - `tracker-key.json` (Fitz's hot key) and `v15-bill1-viewing-key.json` are NEVER read into Python
    memory or printed; signing executes exclusively inside an isolated Ubuntu WSL Node subprocess.
  - Strictly excludes Fitz's Tracker Singleton NFT (`84a9d858...`) and all V12/V15/V14 vaults.
  - Pre-validates TX #1 via live Ergo Mainnet `/transactions/check` before broadcasting the chain.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import (
    ERGO_EXPLORER_WEB,
    ErgoMainnetClient,
    decode_mainnet_p2pk_address,
)
from valun_core.ergo_tx import (
    DEFAULT_TX_FEE_NANOERG,
    ERGO_MINER_FEE_TREE_HEX,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_group_element,
)
from valun_core.schnorr import G, KeyPair, N, _point_mul, decode_point, encode_point
from valun_core.treasury import OPERATING_HOT_WALLET_ADDRESS, PROTECTED_TOKEN_IDS
from valun_core.zk_privacy import (
    NUMS_H_HEX,
    StealthIdentity,
    _hash_to_scalar,
    _note_stream_pad,
    create_shielded_dark_pool_bill,
    decrypt_with_viewing_key,
    pedersen_commit,
)
from valun_core.zk_range_and_clearing import prove_pedersen_range64, verify_pedersen_range64

GENESIS_BILL1_BOX_ID = "7977a77405f95a913d72d2b79e0ec08fa923957059a125a6a6bfaf7dca8dc4e6"

WSL_CHAIN_SIGNER_JS = r"""
const fs = require('fs');
const crypto = require('crypto');
const wasm = require('/home/fitzd/vlergo/app/ergo/node_modules/ergo-lib-wasm-nodejs');

const reqPath = process.argv[2];
const outPath = process.argv[3];
const req = JSON.parse(fs.readFileSync(reqPath, 'utf8'));

// Load Fitz's hot key & Bill #1 Read-Only Viewing Key strictly inside WSL (never echoed!)
const hotKeyObj = JSON.parse(fs.readFileSync('/home/fitzd/valun-ergo-mainnet-pilot/tracker-key.json', 'utf8'));
const hotSkHex = hotKeyObj.secret_hex || hotKeyObj.secret_key_hex;
if (!hotSkHex || hotSkHex.length !== 64) throw new Error('missing hot secret_hex');

const bill1VkFile = JSON.parse(fs.readFileSync('/home/fitzd/valun-ergo-mainnet-pilot/v15-bill1-viewing-key.json', 'utf8'));
const bill1ViewSkHex = bill1VkFile.viewing_key.view_secret_hex;
const bill1ViewPkHex = bill1VkFile.viewing_key.view_pubkey_hex;
if (!bill1ViewSkHex || bill1ViewSkHex.length !== 64) throw new Error('missing bill1 view_secret_hex');

// Compute shared_S = view_sk * ephemR on secp256k1 using Node crypto ECDH (zero external deps!)
function scalarMulCompressed(skHex, pubHex) {
  const ecdh = crypto.createECDH('secp256k1');
  ecdh.setPrivateKey(Buffer.from(skHex, 'hex'));
  const uncomp = ecdh.computeSecret(Buffer.from(pubHex, 'hex'));
  // computeSecret returns only X coordinate (32B); need full compressed point (02/03 || X).
  // Use pure BigInt secp256k1 Jacobian scalar mul for exact Y parity!
  const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
  const mod = (a) => ((a % P) + P) % P;
  const powMod = (b, e) => {
    let r = 1n, base = mod(b), exp = e;
    while (exp > 0n) { if (exp & 1n) r = (r * base) % P; base = (base * base) % P; exp >>= 1n; }
    return r;
  };
  const pubBuf = Buffer.from(pubHex, 'hex');
  const px = BigInt('0x' + pubBuf.subarray(1).toString('hex'));
  const y2 = mod(px * px * px + 7n);
  let py = powMod(y2, (P + 1n) >> 2n);
  const wantOdd = pubBuf[0] === 0x03 ? 1n : 0n;
  if ((py & 1n) !== wantOdd) py = P - py;
  const add = (p1, p2) => {
    if (!p1) return p2; if (!p2) return p1;
    const [x1, y1] = p1, [x2, y2] = p2;
    if (x1 === x2) {
      if (y1 !== y2) return null;
      const m = mod(3n * x1 * x1 * powMod(2n * y1, P - 2n));
      const x3 = mod(m * m - 2n * x1);
      return [x3, mod(m * (x1 - x3) - y1)];
    }
    const m = mod((y2 - y1) * powMod(x2 - x1, P - 2n));
    const x3 = mod(m * m - x1 - x2);
    return [x3, mod(m * (x1 - x3) - y1)];
  };
  let k = BigInt('0x' + skHex), res = null, cur = [px, py];
  while (k > 0n) { if (k & 1n) res = add(res, cur); cur = add(cur, cur); k >>= 1n; }
  const prefix = (res[1] & 1n) === 0n ? '02' : '03';
  return prefix + res[0].toString(16).padStart(64, '0');
}

const G_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const sharedSHex = scalarMulCompressed(bill1ViewSkHex, req.bill1_ephem_r_hex);

const blockHeaders = wasm.BlockHeaders.from_json(req.headers);
const preHeader = wasm.PreHeader.from_block_header(blockHeaders.get(0));
const params = wasm.Parameters.default_parameters();
const ctx = new wasm.ErgoStateContext(preHeader, blockHeaders, params);

function boxFromSignedOutput(signedTx, idx) {
  const b = signedTx.outputs().get(idx);
  return JSON.parse(b.to_json());
}

// =========================================================================
// TX #1: Native Ergo L1 Chaum-Pedersen `proveDHTuple` on Block #1,937,802 Bill #1
// =========================================================================
const tx1Unsigned = JSON.parse(JSON.stringify(req.tx1_unsigned));
tx1Unsigned.inputs[0].extension = {
  '0': '0203',
  '1': '07' + bill1ViewPkHex,
  '3': '07' + sharedSHex,
};
const tx1Secrets = new wasm.SecretKeys();
tx1Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(hotSkHex, 'hex')));
tx1Secrets.add(
  wasm.SecretKey.dht_from_bytes(
    Buffer.from(bill1ViewSkHex, 'hex'),
    Buffer.from(G_HEX, 'hex'),
    Buffer.from(req.bill1_ephem_r_hex, 'hex'),
    Buffer.from(bill1ViewPkHex, 'hex'),
    Buffer.from(sharedSHex, 'hex'),
  )
);
const tx1Wallet = wasm.Wallet.from_secrets(tx1Secrets);
const tx1Signed = tx1Wallet.sign_transaction(
  ctx,
  wasm.UnsignedTransaction.from_json(JSON.stringify(tx1Unsigned)),
  wasm.ErgoBoxes.from_boxes_json(req.tx1_input_boxes),
  wasm.ErgoBoxes.empty(),
);
const tx1Bill1Out = boxFromSignedOutput(tx1Signed, 0);
const tx1HotChangeOut = boxFromSignedOutput(tx1Signed, 1);

// =========================================================================
// TX #2: Mint Live V15 Shielded Dark-Pool Bill #2 (0.003 ERG hiding 0.100 ERG)
// =========================================================================
const tx2Unsigned = JSON.parse(JSON.stringify(req.tx2_unsigned_template));
tx2Unsigned.inputs = [{ boxId: tx1HotChangeOut.boxId, extension: {} }];
const tx2Secrets = new wasm.SecretKeys();
tx2Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(hotSkHex, 'hex')));
const tx2Signed = wasm.Wallet.from_secrets(tx2Secrets).sign_transaction(
  ctx,
  wasm.UnsignedTransaction.from_json(JSON.stringify(tx2Unsigned)),
  wasm.ErgoBoxes.from_boxes_json([tx1HotChangeOut]),
  wasm.ErgoBoxes.empty(),
);
const tx2Bill2Out = boxFromSignedOutput(tx2Signed, 0);
const tx2HotChangeOut = boxFromSignedOutput(tx2Signed, 1);

// =========================================================================
// TX #3: Native Ergo L1 Anonymous `1-of-4` Acceptance House Ring Factoring (Path 2)
// =========================================================================
const tx3Unsigned = JSON.parse(JSON.stringify(req.tx3_unsigned_template));
tx3Unsigned.inputs = [
  { boxId: tx2Bill2Out.boxId, extension: { '0': '0202' } },
  { boxId: tx2HotChangeOut.boxId, extension: {} },
];
const tx3Secrets = new wasm.SecretKeys();
tx3Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(hotSkHex, 'hex')));
tx3Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(req.ephemeral_secrets.house2_sk_hex, 'hex')));
tx3Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(req.ephemeral_secrets.bill2_stealth_sk_hex, 'hex')));
const tx3Signed = wasm.Wallet.from_secrets(tx3Secrets).sign_transaction(
  ctx,
  wasm.UnsignedTransaction.from_json(JSON.stringify(tx3Unsigned)),
  wasm.ErgoBoxes.from_boxes_json([tx2Bill2Out, tx2HotChangeOut]),
  wasm.ErgoBoxes.empty(),
);
const tx3FactoredBillOut = boxFromSignedOutput(tx3Signed, 0);
const tx3HotChangeOut = boxFromSignedOutput(tx3Signed, 1);

// =========================================================================
// TX #4: Native Ergo L1 Zero-Knowledge Confidential Pedersen Split (Path 0)
//   Splits hidden 0.100 ERG -> hidden 0.060 ERG + hidden 0.040 ERG
// =========================================================================
const tx4Unsigned = JSON.parse(JSON.stringify(req.tx4_unsigned_template));
tx4Unsigned.inputs = [
  {
    boxId: tx3FactoredBillOut.boxId,
    extension: {
      '0': '0200',
      '1': '07' + req.tx4_delta_r_pub_hex,
    },
  },
  { boxId: tx3HotChangeOut.boxId, extension: {} },
];
const tx4Secrets = new wasm.SecretKeys();
tx4Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(hotSkHex, 'hex')));
tx4Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(req.ephemeral_secrets.factored_stealth_sk_hex, 'hex')));
tx4Secrets.add(wasm.SecretKey.dlog_from_bytes(Buffer.from(req.ephemeral_secrets.delta_r_sk_hex, 'hex')));
const tx4Signed = wasm.Wallet.from_secrets(tx4Secrets).sign_transaction(
  ctx,
  wasm.UnsignedTransaction.from_json(JSON.stringify(tx4Unsigned)),
  wasm.ErgoBoxes.from_boxes_json([tx3FactoredBillOut, tx3HotChangeOut]),
  wasm.ErgoBoxes.empty(),
);
const tx4ChildAOut = boxFromSignedOutput(tx4Signed, 0);
const tx4ChildBOut = boxFromSignedOutput(tx4Signed, 1);
const tx4HotChangeOut = boxFromSignedOutput(tx4Signed, 2);

fs.writeFileSync(outPath, JSON.stringify({
  tx1: {
    tx_id: tx1Signed.id().to_str(),
    signed_tx: JSON.parse(tx1Signed.to_json()),
    refreshed_bill1_box_id: tx1Bill1Out.boxId,
    shared_s_hex: sharedSHex,
    view_pk_hex: bill1ViewPkHex,
  },
  tx2: {
    tx_id: tx2Signed.id().to_str(),
    signed_tx: JSON.parse(tx2Signed.to_json()),
    bill2_box_id: tx2Bill2Out.boxId,
  },
  tx3: {
    tx_id: tx3Signed.id().to_str(),
    signed_tx: JSON.parse(tx3Signed.to_json()),
    factored_bill2_box_id: tx3FactoredBillOut.boxId,
  },
  tx4: {
    tx_id: tx4Signed.id().to_str(),
    signed_tx: JSON.parse(tx4Signed.to_json()),
    split_child_a_box_id: tx4ChildAOut.boxId,
    split_child_b_box_id: tx4ChildBOut.boxId,
    remaining_hot_float_box_id: tx4HotChangeOut.boxId,
    remaining_hot_float_nanoerg: tx4HotChangeOut.value,
  },
}));
"""


def _win_to_wsl_path(p: pathlib.Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"


def _fetch_last_headers(client: ErgoMainnetClient, count: int = 10) -> list[dict[str, Any]]:
    for url in (client.secondary_url, client.primary_url):
        if not url:
            continue
        try:
            req = urllib.request.Request(f"{url}/blocks/lastHeaders/{count}", headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if isinstance(data, list) and len(data) >= count:
                    return data
        except Exception:
            continue
    raise RuntimeError("failed to fetch last 10 Ergo Mainnet block headers")


def _normalize_regs(raw_regs: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(raw_regs, dict):
        for k, v in raw_regs.items():
            if isinstance(v, dict) and isinstance(v.get("serializedValue"), str):
                out[str(k)] = v["serializedValue"]
            elif isinstance(v, str):
                out[str(k)] = v
    return out


def _box_to_wasm_input(b: dict[str, Any]) -> dict[str, Any]:
    return {
        "boxId": str(b["boxId"]),
        "transactionId": str(b["transactionId"]),
        "index": int(b["index"]),
        "ergoTree": str(b["ergoTree"]),
        "creationHeight": int(b["creationHeight"]),
        "value": int(b["value"]),
        "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (b.get("assets") or [])],
        "additionalRegisters": _normalize_regs(b.get("additionalRegisters")),
    }


def _make_bill_box_output(
    *,
    ergo_tree_hex: str,
    value_nanoerg: int,
    height: int,
    pub_regs: dict[str, Any],
) -> dict[str, Any]:
    return {
        "value": int(value_nanoerg),
        "ergoTree": ergo_tree_hex,
        "assets": [],
        "creationHeight": int(height),
        "additionalRegisters": {
            "R4": sigma_coll_byte(bytes.fromhex(pub_regs["R4_ephemeral_pubkey_hex"])),
            "R5": sigma_group_element(bytes.fromhex(pub_regs["R5_stealth_one_time_pubkey_hex"])),
            "R6": sigma_group_element(bytes.fromhex(pub_regs["R6_pedersen_commitment_hex"])),
            "R7": sigma_coll_group_element([bytes.fromhex(h) for h in pub_regs["R7_acceptance_ring_pubkeys_hex"]]),
            "R8": sigma_coll_byte(bytes.fromhex(pub_regs["R8_salted_spec_hash_hex"])),
            "R9": sigma_coll_byte(bytes.fromhex(pub_regs["R9_encrypted_viewing_note_hex"])),
        },
    }


def _build_shielded_regs(
    *,
    identity: StealthIdentity,
    amount_nanoerg: int,
    blinding_r: int,
    salt16: bytes,
    work_spec: str,
    ring_pks: list[bytes],
) -> tuple[dict[str, Any], int]:
    """Build exact V15 Dark-Pool Bill registers + return the one-time stealth spend secret scalar."""
    import struct
    from valun_core.schnorr import _point_add

    ephem_kp = KeyPair.generate()
    e_scalar = int.from_bytes(ephem_kp.secret_bytes, "big")
    shared_pt = _point_mul(e_scalar, decode_point(identity.view_kp.pubkey))
    assert shared_pt is not None
    shared_s33 = encode_point(shared_pt)

    tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
    one_time_pt = _point_add(_point_mul(tweak, G), decode_point(identity.spend_kp.pubkey))
    assert one_time_pt is not None
    one_time_pk33 = encode_point(one_time_pt)
    stealth_sk = (int.from_bytes(identity.spend_kp.secret_bytes, "big") + tweak) % N
    assert encode_point(_point_mul(stealth_sk, G)) == one_time_pk33

    pedersen_c33, _ = pedersen_commit(amount_nanoerg, blinding_r)
    salted_spec_hash = blake2b256(salt16 + work_spec.encode("utf-8"))

    payload56 = struct.pack(">Q", amount_nanoerg) + blinding_r.to_bytes(32, "big") + salt16
    mac16 = blake2b256(b"valun/v15/note-mac/1:" + shared_s33 + payload56)[:16]
    plain72 = payload56 + mac16
    pad72 = _note_stream_pad(shared_s33, len(plain72))
    enc_note = bytes(a ^ b for a, b in zip(plain72, pad72))

    regs = {
        "R4_ephemeral_pubkey_hex": ephem_kp.pubkey.hex(),
        "R5_stealth_one_time_pubkey_hex": one_time_pk33.hex(),
        "R6_pedersen_commitment_hex": pedersen_c33.hex(),
        "R7_acceptance_ring_pubkeys_hex": [pk.hex() for pk in ring_pks],
        "R8_salted_spec_hash_hex": salted_spec_hash.hex(),
        "R9_encrypted_viewing_note_hex": enc_note.hex(),
    }
    dec = decrypt_with_viewing_key(
        view_secret_bytes=identity.view_kp.secret_bytes,
        spend_pubkey33=identity.spend_kp.pubkey,
        public_registers=regs,
        expected_work_spec=work_spec,
    )
    assert dec["ok"] and dec["amount_nanoerg"] == amount_nanoerg and dec["work_spec_matches"]
    return regs, stealth_sk


def _wait_confirmed(tx_ids: list[str], timeout_sec: int = 600) -> dict[str, dict[str, Any]]:
    deadline = time.time() + timeout_sec
    confirmed: dict[str, dict[str, Any]] = {}
    while time.time() < deadline and len(confirmed) < len(tx_ids):
        for tid in tx_ids:
            if tid in confirmed:
                continue
            try:
                req = urllib.request.Request(
                    f"https://api.ergoplatform.com/api/v1/transactions/{tid}",
                    headers={"Accept": "application/json", "User-Agent": "valun-v15-zk/1"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    tx = json.loads(resp.read().decode("utf-8"))
                inc = int(tx.get("inclusionHeight") or 0)
                if inc > 0:
                    confirmed[tid] = {
                        "inclusion_height": inc,
                        "block_id": str(tx.get("blockId") or ""),
                        "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tid}",
                    }
                    print(json.dumps({"event": "confirmed", "tx_id": tid, "height": inc}), flush=True)
            except Exception:
                pass
        if len(confirmed) < len(tx_ids):
            time.sleep(12.0)
    if len(confirmed) < len(tx_ids):
        raise TimeoutError(f"only {len(confirmed)}/{len(tx_ids)} TXs confirmed within {timeout_sec}s")
    return confirmed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Execute 4 chained live Ergo Mainnet V15 ZK protocol transitions")
    ap.add_argument("--broadcast", action="store_true", help="Broadcast signed chain to Ergo Mainnet (omit for /transactions/check dry-run)")
    ap.add_argument("--confirm-timeout-sec", type=int, default=600)
    args = ap.parse_args(argv)

    client = ErgoMainnetClient()
    height = client._resolve_live_height()
    headers = _fetch_last_headers(client, count=10)
    v15_tree = client.v15_dark_bill_meta["ergo_tree_hex"]
    hot_pk33 = decode_mainnet_p2pk_address(OPERATING_HOT_WALLET_ADDRESS)
    hot_tree = p2pk_ergo_tree_hex(hot_pk33)

    # 1. Fetch LIVE Bill #1 box & LIVE pure-ERG hot float box
    bill1_boxes = client.fetch_unspent_boxes(client.v15_dark_bill_meta["p2s_address"], limit=25)
    bill1 = next((b for b in bill1_boxes if str(b.get("boxId")) == GENESIS_BILL1_BOX_ID), None)
    if bill1 is None:
        raise RuntimeError(f"live Mainnet Bill #1 box {GENESIS_BILL1_BOX_ID} not found unspent")
    bill1_regs = _normalize_regs(bill1.get("additionalRegisters"))
    # R4 is Coll[Byte] = 0e 21 <33B ephemR>
    r4_hex = bill1_regs["R4"]
    assert r4_hex.startswith("0e21") and len(r4_hex) == 4 + 66, f"unexpected R4 format: {r4_hex}"
    bill1_ephem_r_hex = r4_hex[4:]

    hot_boxes = client.fetch_unspent_boxes(OPERATING_HOT_WALLET_ADDRESS, limit=50)
    pure_hot = [
        b for b in hot_boxes
        if not (b.get("assets") or [])
        and all(str(a.get("tokenId", "")).lower() not in PROTECTED_TOKEN_IDS for a in (b.get("assets") or []))
    ]
    pure_hot.sort(key=lambda b: int(b["value"]), reverse=True)
    if not pure_hot or int(pure_hot[0]["value"]) < 8_000_000:
        raise RuntimeError(f"need >= 8,000,000 nanoERG pure-ERG hot float, found {pure_hot[0]['value'] if pure_hot else 0}")
    hot_box = pure_hot[0]
    hot_val = int(hot_box["value"])

    # 2. Construct TX #1 (Native L1 proveDHTuple on Bill #1)
    tx1_change = hot_val - DEFAULT_TX_FEE_NANOERG
    tx1_unsigned = {
        "inputs": [
            {"boxId": str(bill1["boxId"]), "extension": {}},
            {"boxId": str(hot_box["boxId"]), "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            {
                "value": int(bill1["value"]),
                "ergoTree": str(bill1["ergoTree"]),
                "assets": [],
                "creationHeight": height,
                "additionalRegisters": bill1_regs,
            },
            {
                "value": tx1_change,
                "ergoTree": hot_tree,
                "assets": [],
                "creationHeight": height,
                "additionalRegisters": {},
            },
            {
                "value": DEFAULT_TX_FEE_NANOERG,
                "ergoTree": ERGO_MINER_FEE_TREE_HEX,
                "assets": [],
                "creationHeight": height,
                "additionalRegisters": {},
            },
        ],
    }

    # 3. Construct Ephemeral V15 Bill #2 (0.003 ERG hiding 100M nanoERG) + Ring Factor (TX #3) + ZK Split (TX #4)
    bill2_collateral = 3_000_000
    child_collateral = 1_500_000
    v_in = 100_000_000  # Hidden 0.100 ERG
    v_child_a = 60_000_000  # Hidden 0.060 ERG
    v_child_b = 40_000_000  # Hidden 0.040 ERG
    work_spec = "valun-v15-mainnet-dark-pool-confidential-clearing-bill-2"

    house_ring_kps = [KeyPair.from_seed(f"valun/v15/mainnet-house-ring-demo/{i}".encode()) for i in range(4)]
    house_ring_pks = [kp.pubkey for kp in house_ring_kps]

    # Initial recipient stealth identity (Bill #2)
    import os as _os
    from valun_core.zk_privacy import _rand_scalar

    id_init = StealthIdentity.generate()
    r_in = _rand_scalar()
    salt_bytes = _os.urandom(16)
    regs_init, bill2_stealth_sk = _build_shielded_regs(
        identity=id_init,
        amount_nanoerg=v_in,
        blinding_r=r_in,
        salt16=salt_bytes,
        work_spec=work_spec,
        ring_pks=house_ring_pks,
    )

    tx2_change = tx1_change - bill2_collateral - DEFAULT_TX_FEE_NANOERG
    tx2_unsigned_template = {
        "inputs": [],
        "dataInputs": [],
        "outputs": [
            _make_bill_box_output(ergo_tree_hex=v15_tree, value_nanoerg=bill2_collateral, height=height, pub_regs=regs_init),
            {"value": tx2_change, "ergoTree": hot_tree, "assets": [], "creationHeight": height, "additionalRegisters": {}},
            {"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}},
        ],
    }

    # TX #3 (Path 2: Anonymous 1-of-4 House Ring Factoring — rotates R4/R5/R9, preserves R6=C_in, R7=ring, R8=saltedSpec!)
    id_factored = StealthIdentity.generate()
    regs_factored, factored_stealth_sk = _build_shielded_regs(
        identity=id_factored,
        amount_nanoerg=v_in,
        blinding_r=r_in,
        salt16=salt_bytes,
        work_spec=work_spec,
        ring_pks=house_ring_pks,
    )
    assert regs_factored["R6_pedersen_commitment_hex"] == regs_init["R6_pedersen_commitment_hex"]
    assert regs_factored["R8_salted_spec_hash_hex"] == regs_init["R8_salted_spec_hash_hex"]
    assert regs_factored["R5_stealth_one_time_pubkey_hex"] != regs_init["R5_stealth_one_time_pubkey_hex"]

    tx3_change = tx2_change - DEFAULT_TX_FEE_NANOERG
    tx3_unsigned_template = {
        "inputs": [],
        "dataInputs": [],
        "outputs": [
            _make_bill_box_output(ergo_tree_hex=v15_tree, value_nanoerg=bill2_collateral, height=height, pub_regs=regs_factored),
            {"value": tx3_change, "ergoTree": hot_tree, "assets": [], "creationHeight": height, "additionalRegisters": {}},
            {"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}},
        ],
    }

    # TX #4 (Path 0: Zero-Knowledge Confidential Pedersen Split — 100M -> 60M + 40M + V16 64-Bit Range Proofs!)
    id_child_a = StealthIdentity.generate()
    id_child_b = StealthIdentity.generate()
    r_a = _rand_scalar()
    r_b = _rand_scalar()
    regs_a, _ = _build_shielded_regs(
        identity=id_child_a,
        amount_nanoerg=v_child_a,
        blinding_r=r_a,
        salt16=salt_bytes,
        work_spec=work_spec,
        ring_pks=house_ring_pks,
    )
    regs_b, _ = _build_shielded_regs(
        identity=id_child_b,
        amount_nanoerg=v_child_b,
        blinding_r=r_b,
        salt16=salt_bytes,
        work_spec=work_spec,
        ring_pks=house_ring_pks,
    )
    delta_r = (r_in - r_a - r_b) % N
    assert delta_r != 0
    delta_r_pub = encode_point(_point_mul(delta_r, G)).hex()

    # Generate & statelessly verify V16 64-bit ZK Range Proofs on BOTH live Mainnet split children!
    rp_a = prove_pedersen_range64(value=v_child_a, blinding=r_a)
    rp_b = prove_pedersen_range64(value=v_child_b, blinding=r_b)
    assert rp_a["commitment_hex"] == regs_a["R6_pedersen_commitment_hex"]
    assert rp_b["commitment_hex"] == regs_b["R6_pedersen_commitment_hex"]
    assert verify_pedersen_range64(rp_a) is True
    assert verify_pedersen_range64(rp_b) is True

    tx4_change = tx3_change - DEFAULT_TX_FEE_NANOERG
    assert tx4_change >= 2_000_000, f"unexpectedly low remaining float: {tx4_change}"
    tx4_unsigned_template = {
        "inputs": [],
        "dataInputs": [],
        "outputs": [
            _make_bill_box_output(ergo_tree_hex=v15_tree, value_nanoerg=child_collateral, height=height, pub_regs=regs_a),
            _make_bill_box_output(ergo_tree_hex=v15_tree, value_nanoerg=child_collateral, height=height, pub_regs=regs_b),
            {"value": tx4_change, "ergoTree": hot_tree, "assets": [], "creationHeight": height, "additionalRegisters": {}},
            {"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}},
        ],
    }

    # Sign all 4 chained TXs inside isolated Ubuntu WSL Node subprocess!
    with tempfile.TemporaryDirectory(prefix="valun-v15-chain-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        js_path = tmp / "sign_chain.cjs"
        req_path = tmp / "req.json"
        out_path = tmp / "signed.json"
        js_path.write_text(WSL_CHAIN_SIGNER_JS, encoding="utf-8")
        req_path.write_text(
            json.dumps(
                {
                    "headers": headers,
                    "bill1_ephem_r_hex": bill1_ephem_r_hex,
                    "tx1_unsigned": tx1_unsigned,
                    "tx1_input_boxes": [_box_to_wasm_input(bill1), _box_to_wasm_input(hot_box)],
                    "tx2_unsigned_template": tx2_unsigned_template,
                    "tx3_unsigned_template": tx3_unsigned_template,
                    "tx4_unsigned_template": tx4_unsigned_template,
                    "tx4_delta_r_pub_hex": delta_r_pub,
                    "ephemeral_secrets": {
                        "house2_sk_hex": house_ring_kps[2].secret_bytes.hex(),
                        "bill2_stealth_sk_hex": f"{bill2_stealth_sk:064x}",
                        "factored_stealth_sk_hex": f"{factored_stealth_sk:064x}",
                        "delta_r_sk_hex": f"{delta_r:064x}",
                    },
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                "wsl.exe",
                "-d",
                "Ubuntu",
                "--",
                "/home/fitzd/.local/opt/node/bin/node",
                _win_to_wsl_path(js_path),
                _win_to_wsl_path(req_path),
                _win_to_wsl_path(out_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"WSL chain signer failed (rc={proc.returncode}): {proc.stderr.strip()}")
        signed = json.loads(out_path.read_text(encoding="utf-8"))

    # Pre-validate TX #1 against live Ergo Mainnet `/transactions/check`!
    chk1 = client.check_signed_tx(signed["tx1"]["signed_tx"])
    print(json.dumps({"event": "tx1_check", "valid": chk1.get("valid"), "tx_id": signed["tx1"]["tx_id"], "detail": chk1.get("detail")}), flush=True)
    if not chk1.get("valid"):
        raise RuntimeError(f"TX #1 (/transactions/check) rejected: {chk1}")

    if not args.broadcast:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "tx1_check_valid": True,
                    "tx_ids": [signed[k]["tx_id"] for k in ("tx1", "tx2", "tx3", "tx4")],
                    "remaining_hot_float_nanoerg": signed["tx4"]["remaining_hot_float_nanoerg"],
                    "v16_range64_child_a_verified": True,
                    "v16_range64_child_b_verified": True,
                },
                indent=2,
            ),
            flush=True,
        )
        return 0

    # Broadcast sequentially so Mainnet mempool chains TX #1 -> TX #2 -> TX #3 -> TX #4 cleanly!
    bcast_results: dict[str, Any] = {}
    for label in ("tx1", "tx2", "tx3", "tx4"):
        res = client.broadcast_signed_tx(signed[label]["signed_tx"])
        bcast_results[label] = res
        print(json.dumps({"event": "broadcast_accepted", "label": label, "tx_id": res["tx_id"]}), flush=True)
        time.sleep(1.5)

    tx_ids = [signed[k]["tx_id"] for k in ("tx1", "tx2", "tx3", "tx4")]
    confs = _wait_confirmed(tx_ids, timeout_sec=args.confirm_timeout_sec)

    receipt = {
        "schema": "valun-v15-mainnet-zk-transitions/1",
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "network": "ergo-mainnet",
        "v15_dark_bill_p2s_address": client.v15_dark_bill_meta["p2s_address"],
        "nums_pedersen_h_hex": NUMS_H_HEX,
        "inclusion_height": max(c["inclusion_height"] for c in confs.values()),
        "total_miner_fees_nanoerg": 4 * DEFAULT_TX_FEE_NANOERG,
        "remaining_hot_float_nanoerg": int(signed["tx4"]["remaining_hot_float_nanoerg"]),
        "tracker_singleton_nft_untouched": True,
        "confirmed_zk_transitions": {
            "tx1_l1_prove_dht_viewing_audit": {
                "path": "Path 3 (proveDHTuple(G, ephemR, viewPk, sharedS))",
                "tx_id": signed["tx1"]["tx_id"],
                "explorer_url": confs[signed["tx1"]["tx_id"]]["explorer_url"],
                "inclusion_height": confs[signed["tx1"]["tx_id"]]["inclusion_height"],
                "block_id": confs[signed["tx1"]["tx_id"]]["block_id"],
                "spent_box_id": GENESIS_BILL1_BOX_ID,
                "refreshed_box_id": signed["tx1"]["refreshed_bill1_box_id"],
                "spend_key_required": False,
                "view_secret_exposed_onchain": False,
                "verified_by_ergo_l1_consensus": True,
            },
            "tx2_v15_shielded_bill2_mint": {
                "path": "Genesis Mint (768B V15 Shielded Dark-Pool Bill #2)",
                "tx_id": signed["tx2"]["tx_id"],
                "explorer_url": confs[signed["tx2"]["tx_id"]]["explorer_url"],
                "inclusion_height": confs[signed["tx2"]["tx_id"]]["inclusion_height"],
                "block_id": confs[signed["tx2"]["tx_id"]]["block_id"],
                "box_id": signed["tx2"]["bill2_box_id"],
                "box_collateral_nanoerg": bill2_collateral,
                "hidden_face_committed_in_r6_nanoerg": v_in,
                "r6_pedersen_commitment_hex": regs_init["R6_pedersen_commitment_hex"],
            },
            "tx3_l1_anonymous_1of4_ring_factoring": {
                "path": "Path 2 (proveDlog(h0) || proveDlog(h1) || proveDlog(h2) || proveDlog(h3))",
                "tx_id": signed["tx3"]["tx_id"],
                "explorer_url": confs[signed["tx3"]["tx_id"]]["explorer_url"],
                "inclusion_height": confs[signed["tx3"]["tx_id"]]["inclusion_height"],
                "block_id": confs[signed["tx3"]["tx_id"]]["block_id"],
                "factored_box_id": signed["tx3"]["factored_bill2_box_id"],
                "ring_size": 4,
                "signer_identity_hidden_in_l1_consensus": True,
                "stealth_key_rotated": True,
                "r5_before_hex": regs_init["R5_stealth_one_time_pubkey_hex"],
                "r5_after_hex": regs_factored["R5_stealth_one_time_pubkey_hex"],
            },
            "tx4_l1_zk_pedersen_confidential_split": {
                "path": "Path 0 (C_in == C_out0 * C_out1 * deltaR && proveDlog(deltaR))",
                "tx_id": signed["tx4"]["tx_id"],
                "explorer_url": confs[signed["tx4"]["tx_id"]]["explorer_url"],
                "inclusion_height": confs[signed["tx4"]["tx_id"]]["inclusion_height"],
                "block_id": confs[signed["tx4"]["tx_id"]]["block_id"],
                "child_a_box_id": signed["tx4"]["split_child_a_box_id"],
                "child_b_box_id": signed["tx4"]["split_child_b_box_id"],
                "child_a_commitment_hex": regs_a["R6_pedersen_commitment_hex"],
                "child_b_commitment_hex": regs_b["R6_pedersen_commitment_hex"],
                "delta_r_point_hex": delta_r_pub,
                "plaintext_amounts_onchain": False,
                "verified_conservation_in_l1_consensus": "0.100 ERG (hidden) == 0.060 ERG (hidden) + 0.040 ERG (hidden)",
                "v16_range64_child_a_root_hex": rp_a["e_root_hex"],
                "v16_range64_child_b_root_hex": rp_b["e_root_hex"],
                "v16_range64_both_verified": True,
            },
        },
    }

    for target in (
        REPO_ROOT / "contracts" / "V15_MAINNET_ZK_TRANSITIONS.json",
        REPO_ROOT / "valun_core" / "package_data" / "V15_MAINNET_ZK_TRANSITIONS.json",
    ):
        target.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    # Also ensure ERGO_MAINNET_LIVE_PROOFS.json is mirrored into package_data for container resilience!
    src_genesis = REPO_ROOT / "contracts" / "ERGO_MAINNET_LIVE_PROOFS.json"
    if src_genesis.exists():
        (REPO_ROOT / "valun_core" / "package_data" / "ERGO_MAINNET_LIVE_PROOFS.json").write_text(
            src_genesis.read_text(encoding="utf-8"), encoding="utf-8"
        )

    print(json.dumps({"event": "all_4_mainnet_zk_transitions_confirmed", "receipt": receipt}, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
