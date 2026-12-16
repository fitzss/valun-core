// Zero-RPC Browser-Runnable Ergo Autolykos2 NiPoPoW + Scorex AVL+ `stateRoot` Verifier.
// Pure ES module: ZERO trusted RPC endpoints, ZERO fetch/XHR calls, ZERO external npm dependencies.
// Compatible with modern Browser Web contexts and Node.js ES modules.

export const AUTOLYKOS2_N_MAINNET_BASE = 67_108_864; // 2^26
export const AUTOLYKOS2_K = 32;
export const EMPTY_AVL_DIGEST_HEX32 =
  "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e1609";

const SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_EXP = (SECP_P - 1n) >> 1n;
const UINT256_ONE = 1n << 256n;

export class NipopowVerificationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "NipopowVerificationError";
    this.code = code;
  }
}

function fail(code, message) {
  throw new NipopowVerificationError(code, message);
}

// ---------------------------------------------------------------------------
// Fast Zero-Dep Browser-Compatible RFC 7693 BLAKE2b-256 (Split 32-bit Words)
// ---------------------------------------------------------------------------

const BLAKE2B_IV_LO = new Uint32Array([
  0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
  0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179,
]);
const BLAKE2B_IV_HI = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const BLAKE2B_SIGMA = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
]);

const _vLo = new Uint32Array(16);
const _vHi = new Uint32Array(16);
const _mLo = new Uint32Array(16);
const _mHi = new Uint32Array(16);

function _blake2bG(a, b, c, d, ix, iy) {
  let alo = _vLo[a] >>> 0, ahi = _vHi[a] >>> 0;
  let blo = _vLo[b] >>> 0, bhi = _vHi[b] >>> 0;
  let clo = _vLo[c] >>> 0, chi = _vHi[c] >>> 0;
  let dlo = _vLo[d] >>> 0, dhi = _vHi[d] >>> 0;

  // a = a + b + m[ix] (pure 32-bit integer carry, zero float division)
  let t = (alo + blo) >>> 0;
  let c1 = t < alo ? 1 : 0;
  let mlo = _mLo[ix] >>> 0;
  alo = (t + mlo) >>> 0;
  ahi = (ahi + bhi + (_mHi[ix] >>> 0) + c1 + (alo < t ? 1 : 0)) >>> 0;

  // d = ROTR32(d ^ a)
  let xlo = (dlo ^ alo) >>> 0, xhi = (dhi ^ ahi) >>> 0;
  dlo = xhi;
  dhi = xlo;

  // c = c + d
  t = (clo + dlo) >>> 0;
  chi = (chi + dhi + (t < clo ? 1 : 0)) >>> 0;
  clo = t;

  // b = ROTR24(b ^ c)
  xlo = blo ^ clo;
  xhi = bhi ^ chi;
  blo = ((xlo >>> 24) | (xhi << 8)) >>> 0;
  bhi = ((xhi >>> 24) | (xlo << 8)) >>> 0;

  // a = a + b + m[iy]
  t = (alo + blo) >>> 0;
  c1 = t < alo ? 1 : 0;
  mlo = _mLo[iy] >>> 0;
  alo = (t + mlo) >>> 0;
  ahi = (ahi + bhi + (_mHi[iy] >>> 0) + c1 + (alo < t ? 1 : 0)) >>> 0;

  // d = ROTR16(d ^ a)
  xlo = dlo ^ alo;
  xhi = dhi ^ ahi;
  dlo = ((xlo >>> 16) | (xhi << 16)) >>> 0;
  dhi = ((xhi >>> 16) | (xlo << 16)) >>> 0;

  // c = c + d
  t = (clo + dlo) >>> 0;
  chi = (chi + dhi + (t < clo ? 1 : 0)) >>> 0;
  clo = t;

  // b = ROTR63(b ^ c) == ROTL1(b ^ c)
  xlo = blo ^ clo;
  xhi = bhi ^ chi;
  blo = ((xlo << 1) | (xhi >>> 31)) >>> 0;
  bhi = ((xhi << 1) | (xlo >>> 31)) >>> 0;

  _vLo[a] = alo; _vHi[a] = ahi;
  _vLo[b] = blo; _vHi[b] = bhi;
  _vLo[c] = clo; _vHi[c] = chi;
  _vLo[d] = dlo; _vHi[d] = dhi;
}

function _blake2bCompress(hLo, hHi, block, offset, tLo, tHi, last) {
  for (let i = 0; i < 8; i++) {
    _vLo[i] = hLo[i];
    _vHi[i] = hHi[i];
    _vLo[i + 8] = BLAKE2B_IV_LO[i];
    _vHi[i + 8] = BLAKE2B_IV_HI[i];
  }
  _vLo[12] ^= tLo;
  _vHi[12] ^= tHi;
  if (last) {
    _vLo[14] = ~_vLo[14] >>> 0;
    _vHi[14] = ~_vHi[14] >>> 0;
  }
  for (let i = 0; i < 16; i++) {
    const p = offset + i * 8;
    _mLo[i] = (block[p] | (block[p + 1] << 8) | (block[p + 2] << 16) | (block[p + 3] << 24)) >>> 0;
    _mHi[i] = (block[p + 4] | (block[p + 5] << 8) | (block[p + 6] << 16) | (block[p + 7] << 24)) >>> 0;
  }
  for (let r = 0; r < 12; r++) {
    const s = r * 16;
    _blake2bG(0, 4, 8, 12, BLAKE2B_SIGMA[s + 0], BLAKE2B_SIGMA[s + 1]);
    _blake2bG(1, 5, 9, 13, BLAKE2B_SIGMA[s + 2], BLAKE2B_SIGMA[s + 3]);
    _blake2bG(2, 6, 10, 14, BLAKE2B_SIGMA[s + 4], BLAKE2B_SIGMA[s + 5]);
    _blake2bG(3, 7, 11, 15, BLAKE2B_SIGMA[s + 6], BLAKE2B_SIGMA[s + 7]);
    _blake2bG(0, 5, 10, 15, BLAKE2B_SIGMA[s + 8], BLAKE2B_SIGMA[s + 9]);
    _blake2bG(1, 6, 11, 12, BLAKE2B_SIGMA[s + 10], BLAKE2B_SIGMA[s + 11]);
    _blake2bG(2, 7, 8, 13, BLAKE2B_SIGMA[s + 12], BLAKE2B_SIGMA[s + 13]);
    _blake2bG(3, 4, 9, 14, BLAKE2B_SIGMA[s + 14], BLAKE2B_SIGMA[s + 15]);
  }
  for (let i = 0; i < 8; i++) {
    hLo[i] = (hLo[i] ^ _vLo[i] ^ _vLo[i + 8]) >>> 0;
    hHi[i] = (hHi[i] ^ _vHi[i] ^ _vHi[i + 8]) >>> 0;
  }
}

export function blake2b256(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const hLo = new Uint32Array(BLAKE2B_IV_LO);
  const hHi = new Uint32Array(BLAKE2B_IV_HI);
  hLo[0] = (hLo[0] ^ 0x01010020) >>> 0;

  const len = bytes.length;
  let offset = 0;
  let tLo = 0;
  let tHi = 0;

  while (len - offset > 128) {
    const nextLo = (tLo + 128) >>> 0;
    if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
    tLo = nextLo;
    _blake2bCompress(hLo, hHi, bytes, offset, tLo, tHi, false);
    offset += 128;
  }

  const tail = new Uint8Array(128);
  const rem = len - offset;
  if (rem > 0) tail.set(bytes.subarray(offset, offset + rem), 0);
  const nextLo = (tLo + rem) >>> 0;
  if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
  tLo = nextLo;
  _blake2bCompress(hLo, hHi, tail, 0, tLo, tHi, true);

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    const lo = hLo[i], hi = hHi[i];
    const p = i * 8;
    out[p] = lo & 0xff;
    out[p + 1] = (lo >>> 8) & 0xff;
    out[p + 2] = (lo >>> 16) & 0xff;
    out[p + 3] = (lo >>> 24) & 0xff;
    out[p + 4] = hi & 0xff;
    out[p + 5] = (hi >>> 8) & 0xff;
    out[p + 6] = (hi >>> 16) & 0xff;
    out[p + 7] = (hi >>> 24) & 0xff;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Byte / Hex / Math Primitives
// ---------------------------------------------------------------------------

const AUTOLYKOS2_M_PAD = (() => {
  const buf = new Uint8Array(1024 * 8);
  for (let i = 0; i < 1024; i++) {
    buf[i * 8 + 6] = (i >>> 8) & 0xff;
    buf[i * 8 + 7] = i & 0xff;
  }
  return buf;
})();

export function toHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function fromHex(hexStr, expectedBytes = null, errCode = "E_HEX_FORMAT") {
  if (typeof hexStr !== "string" || hexStr.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hexStr)) {
    fail(errCode, "Malformed hexadecimal string");
  }
  if (expectedBytes !== null && hexStr.length !== expectedBytes * 2) {
    fail(errCode, `Expected ${expectedBytes} bytes, got ${hexStr.length / 2}`);
  }
  const out = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

function uint32Be(n) {
  const b = new Uint8Array(4);
  b[0] = (n >>> 24) & 0xff;
  b[1] = (n >>> 16) & 0xff;
  b[2] = (n >>> 8) & 0xff;
  b[3] = n & 0xff;
  return b;
}

function readUint32Be(bytes, offset = 0) {
  return (
    ((bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3]) >>> 0
  );
}

function bytesToBigIntBe(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function bigIntToBytes32Be(value) {
  if (value < 0n || value >= UINT256_ONE) {
    fail("E_POW_OVERFLOW", "Autolykos2 accumulator overflowed uint256");
  }
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function vlqEncode(num) {
  if (!Number.isSafeInteger(num) || num < 0) {
    fail("E_HEADER_FORMAT", "VLQ integer must be a non-negative safe integer");
  }
  const out = [];
  let v = BigInt(num);
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return Uint8Array.from(out);
}

function modPow(base, exp, mod) {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

export function assertSecp256k1Compressed(pubBytes, errCode = "E_INVALID_PUBKEY") {
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== 33 || (pubBytes[0] !== 2 && pubBytes[0] !== 3)) {
    fail(errCode, "Expected 33-byte compressed secp256k1 public key");
  }
  const x = bytesToBigIntBe(pubBytes.subarray(1, 33));
  if (x <= 0n || x >= SECP_P) fail(errCode, "secp256k1 x-coordinate out of field");
  const rhs = (modPow(x, 3n, SECP_P) + 7n) % SECP_P;
  if (modPow(rhs, SECP_EXP, SECP_P) !== 1n) {
    fail(errCode, "Compressed key is not on secp256k1 curve");
  }
}

// ---------------------------------------------------------------------------
// Ergo Header v2 Serialization & Autolykos v2 PoW Verifier
// ---------------------------------------------------------------------------

export function decodeCompactNBits(nbitsBytes4) {
  if (nbitsBytes4.length !== 4) fail("E_NBITS_INVALID", "nBits must be 4 bytes");
  const size = nbitsBytes4[0];
  const signBit = nbitsBytes4[1] & 0x80;
  const word = ((nbitsBytes4[1] & 0x7f) << 16) | (nbitsBytes4[2] << 8) | nbitsBytes4[3];
  if (signBit !== 0 || word === 0 || size === 0 || size > 32) {
    fail("E_NBITS_INVALID", "Malformed compact difficulty target nBits");
  }
  const wBig = BigInt(word);
  const target = size >= 3 ? wBig << BigInt(8 * (size - 3)) : wBig >> BigInt(8 * (3 - size));
  if (target <= 0n || target >= UINT256_ONE) {
    fail("E_NBITS_INVALID", "Decoded nBits target outside uint256");
  }
  return target;
}

export function serializeHeaderWithoutPow(header) {
  if (!header || typeof header !== "object") fail("E_HEADER_FORMAT", "Header object required");
  const version = Number(header.version);
  if (version !== 2 && version !== 3) fail("E_HEADER_VERSION", "Autolykos2 requires Ergo Header v2/v3");
  const parentId = fromHex(header.parent_id_hex, 32, "E_HEADER_FORMAT");
  const adRoot = fromHex(header.ad_proofs_root_hex, 32, "E_HEADER_FORMAT");
  const txRoot = fromHex(header.transactions_root_hex, 32, "E_HEADER_FORMAT");
  const stateRoot = fromHex(header.state_root_hex, 33, "E_HEADER_FORMAT");
  const extHash = fromHex(header.extension_hash_hex, 32, "E_HEADER_FORMAT");
  const nbits = fromHex(header.nbits_hex, 4, "E_HEADER_FORMAT");
  const votes = fromHex(header.votes_hex, 3, "E_HEADER_FORMAT");
  const tsBytes = vlqEncode(header.timestamp);
  const hBytes = vlqEncode(header.height);
  return concatBytes(
    Uint8Array.of(version),
    parentId,
    adRoot,
    txRoot,
    stateRoot,
    tsBytes,
    extHash,
    nbits,
    hBytes,
    votes,
    Uint8Array.of(0),
  );
}

export function verifyAutolykos2Header(header, autolykosN = AUTOLYKOS2_N_MAINNET_BASE) {
  const withoutPow = serializeHeaderWithoutPow(header);
  const minerPk = fromHex(header.miner_pk_hex, 33, "E_HEADER_FORMAT");
  assertSecp256k1Compressed(minerPk, "E_MINER_PUBKEY");
  const nonce8 = fromHex(header.nonce_hex, 8, "E_HEADER_FORMAT");
  const nbits4 = fromHex(header.nbits_hex, 4, "E_NBITS_INVALID");
  const target = decodeCompactNBits(nbits4);

  const fullBytes = concatBytes(withoutPow, minerPk, nonce8);
  const computedIdHex = toHex(blake2b256(fullBytes));
  if (typeof header.id_hex !== "string" || header.id_hex.toLowerCase() !== computedIdHex) {
    fail("E_HEADER_ID_MISMATCH", `Header ID mismatch at height ${header.height}`);
  }

  const msg32 = blake2b256(withoutPow);
  const nBig = BigInt(autolykosN);
  const hBe4 = uint32Be(header.height >>> 0);

  // Scratch buffer [index4 || height4 || M_PAD(8192B)] allocated once per header verification
  const tableInput = new Uint8Array(4 + 4 + AUTOLYKOS2_M_PAD.length);
  tableInput.set(hBe4, 4);
  tableInput.set(AUTOLYKOS2_M_PAD, 8);

  const e = blake2b256(concatBytes(msg32, nonce8));
  const iBase = Number(bytesToBigIntBe(e.subarray(24, 32)) % nBig);
  tableInput[0] = (iBase >>> 24) & 0xff;
  tableInput[1] = (iBase >>> 16) & 0xff;
  tableInput[2] = (iBase >>> 8) & 0xff;
  tableInput[3] = iBase & 0xff;
  const fBase = blake2b256(tableInput).subarray(1, 32);

  const seedHash = blake2b256(concatBytes(fBase, msg32, nonce8));
  const ext64 = concatBytes(seedHash, seedHash);

  let sum = 0n;
  for (let r = 0; r < AUTOLYKOS2_K; r++) {
    const j = Number(BigInt(readUint32Be(ext64, r)) % nBig);
    tableInput[0] = (j >>> 24) & 0xff;
    tableInput[1] = (j >>> 16) & 0xff;
    tableInput[2] = (j >>> 8) & 0xff;
    tableInput[3] = j & 0xff;
    const elem31 = blake2b256(tableInput).subarray(1, 32);
    sum += bytesToBigIntBe(elem31);
  }

  const hit = bytesToBigIntBe(blake2b256(bigIntToBytes32Be(sum)));
  if (hit >= target) {
    fail("E_POW_INVALID", `Autolykos2 PoW hit >= target at height ${header.height}`);
  }

  let level = 0;
  if (hit === 0n) {
    level = 255;
  } else {
    while ((hit << BigInt(level + 1)) < target && level < 255) {
      level++;
    }
  }
  const difficulty = UINT256_ONE / target;
  return {
    idHex: computedIdHex,
    height: header.height,
    hit,
    target,
    difficulty,
    level,
  };
}

// ---------------------------------------------------------------------------
// Extension Interlink Merkle Branch & Scorex AVL+ `stateRoot` Verifiers
// ---------------------------------------------------------------------------

export function verifyExtensionInterlinkProof(extensionHashHex, expectedLevel, expectedTargetIdHex, proof) {
  if (!proof || typeof proof !== "object" || !Array.isArray(proof.siblings)) {
    return false;
  }
  const key = fromHex(proof.leaf_key_hex, 2, "E_INTERLINK_MERKLE_INVALID");
  const val = fromHex(proof.leaf_value_hex, 32, "E_INTERLINK_MERKLE_INVALID");
  if (key[0] !== 0x01 || key[1] !== expectedLevel) {
    return false;
  }
  if (toHex(val) !== expectedTargetIdHex.toLowerCase()) {
    return false;
  }
  let cur = blake2b256(
    concatBytes(Uint8Array.of(0x00, key.length), key, Uint8Array.of(val.length), val),
  );
  for (const step of proof.siblings) {
    if (!step || (step.side !== "L" && step.side !== "R")) return false;
    const sib = fromHex(step.hash_hex, 32, "E_INTERLINK_MERKLE_INVALID");
    cur =
      step.side === "R"
        ? blake2b256(concatBytes(Uint8Array.of(0x01), cur, sib))
        : blake2b256(concatBytes(Uint8Array.of(0x01), sib, cur));
  }
  return toHex(cur) === extensionHashHex.toLowerCase();
}

function compareBytesLex(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}

export function verifyScorexAvlLookupProof(stateRootHex33, queryKeyHex32, expectedValueBytes, avlProof) {
  if (!avlProof || typeof avlProof !== "object" || avlProof.found !== true || !Array.isArray(avlProof.path)) {
    return false;
  }
  const expectedDigest33 = fromHex(stateRootHex33, 33, "E_STATEROOT_PROOF_INVALID");
  const queryKey = fromHex(queryKeyHex32, 32, "E_STATEROOT_PROOF_INVALID");
  const leafKey = fromHex(avlProof.leaf_key_hex, 32, "E_STATEROOT_PROOF_INVALID");
  const leafNext = fromHex(avlProof.leaf_next_key_hex, 32, "E_STATEROOT_PROOF_INVALID");
  const leafVal = fromHex(avlProof.leaf_value_hex, null, "E_STATEROOT_PROOF_INVALID");

  if (toHex(queryKey) !== toHex(leafKey)) return false;
  if (compareBytesLex(leafKey, leafNext) >= 0) return false;
  if (leafVal.length !== expectedValueBytes.length || compareBytesLex(leafVal, expectedValueBytes) !== 0) {
    return false;
  }
  const treeHeight = Number(avlProof.tree_height);
  if (!Number.isInteger(treeHeight) || treeHeight < 0 || treeHeight > 255) return false;

  let cur = blake2b256(concatBytes(Uint8Array.of(0x00), leafKey, leafVal, leafNext));
  for (const step of avlProof.path) {
    if (!step || (step.side !== "L" && step.side !== "R")) return false;
    const bal = Number(step.balance);
    if (bal !== -1 && bal !== 0 && bal !== 1) return false;
    const balU8 = bal & 0xff;
    const sib = fromHex(step.sibling_hex, 32, "E_STATEROOT_PROOF_INVALID");
    cur =
      step.side === "L"
        ? blake2b256(concatBytes(Uint8Array.of(0x01, balU8), cur, sib))
        : blake2b256(concatBytes(Uint8Array.of(0x01, balU8), sib, cur));
  }
  const computedDigest33 = concatBytes(cur, Uint8Array.of(treeHeight));
  return compareBytesLex(computedDigest33, expectedDigest33) === 0;
}

export function parseAndVerifyVaultBox(boxIdHex, boxBytesHex) {
  const expectedId = fromHex(boxIdHex, 32, "E_VAULT_BOX_MISMATCH");
  const raw = fromHex(boxBytesHex, 185, "E_VAULT_BOX_MISMATCH");
  if (raw[0] !== 0xe6) fail("E_VAULT_BOX_MISMATCH", "Unexpected Ergo box frame tag");
  const computedId = blake2b256(raw);
  if (compareBytesLex(computedId, expectedId) !== 0) {
    fail("E_VAULT_BOX_MISMATCH", "Serialized Vault UTXO box does not hash to boxId");
  }
  const valueNanoerg = bytesToBigIntBe(raw.subarray(1, 9));
  const creationHeight = readUint32Be(raw, 41);
  const tokenCount = raw[45];
  if (tokenCount < 1) fail("E_VAULT_BOX_MISMATCH", "Vault box missing singleton NFT");
  const vaultNftIdHex = toHex(raw.subarray(46, 78));
  const nftAmount = bytesToBigIntBe(raw.subarray(78, 86));
  if (nftAmount !== 1n) fail("E_VAULT_BOX_MISMATCH", "Singleton Vault NFT amount must equal 1");
  const bankHotBytes = raw.subarray(86, 119);
  assertSecp256k1Compressed(bankHotBytes, "E_HOTKEY_MISMATCH");
  const bankHotPubkeyHex = toHex(bankHotBytes);
  const vaultR8Hex = toHex(raw.subarray(119, 151));
  return {
    boxIdHex: toHex(expectedId),
    valueNanoerg: valueNanoerg.toString(),
    creationHeight,
    vaultNftIdHex,
    bankHotPubkeyHex,
    vaultR8Hex,
  };
}

// ---------------------------------------------------------------------------
// Complete Zero-RPC NiPoPoW + `l1_boot_anchor` (`state_receipt/2`) Verifier
// ---------------------------------------------------------------------------

export function verifyNipopowAndL1BootAnchor(bundle, overridePolicy = null) {
  const tStart = performance.now();
  if (!bundle || typeof bundle !== "object" || !bundle.proof) {
    fail("E_BUNDLE_FORMAT", "Malformed NiPoPoW proof bundle");
  }
  const policy = { ...(bundle.policy || {}), ...(overridePolicy || {}) };
  const proof = bundle.proof;
  const prefix = proof.prefix;
  const suffix = proof.suffix;
  const interlinkProofs = proof.interlink_proofs || [];

  if (!Array.isArray(prefix) || prefix.length < 1 || !Array.isArray(suffix) || suffix.length < 1) {
    fail("E_PROOF_EMPTY", "NiPoPoW prefix and suffix must be non-empty");
  }
  const m = Number(policy.m ?? 6);
  const k = Number(policy.k ?? 1);
  const autolykosN = Number(policy.autolykos_n ?? AUTOLYKOS2_N_MAINNET_BASE);
  if (suffix.length < k) {
    fail("E_SUFFIX_TOO_SHORT", `Suffix length ${suffix.length} < required k=${k}`);
  }
  if (typeof policy.genesis_id !== "string" || policy.genesis_id.length !== 64) {
    fail("E_GENESIS_POLICY", "Pinned 32-byte genesis_id required in client policy");
  }

  // 1. Verify Autolykos2 PoW on every prefix header + strict ascending height/timestamp
  const verifiedMeta = new Map();
  let cumulativeWork = 0n;
  for (let i = 0; i < prefix.length; i++) {
    const h = prefix[i];
    const meta = verifyAutolykos2Header(h, autolykosN);
    if (i === 0) {
      if (h.height !== 0 || meta.idHex !== policy.genesis_id.toLowerCase()) {
        fail("E_GENESIS_MISMATCH", "NiPoPoW prefix[0] does not match pinned genesis block ID");
      }
    } else {
      const prev = prefix[i - 1];
      if (h.height <= prev.height || h.timestamp <= prev.timestamp) {
        fail("E_PREFIX_ORDER", "NiPoPoW prefix heights and timestamps must strictly increase");
      }
    }
    verifiedMeta.set(meta.idHex, meta);
    cumulativeWork += meta.difficulty;
  }

  // 2. Verify Autolykos2 PoW + strict contiguous parent hash & height links across suffix
  for (let j = 0; j < suffix.length; j++) {
    const h = suffix[j];
    const meta = verifyAutolykos2Header(h, autolykosN);
    if (j === 0) {
      const tipPrefix = prefix[prefix.length - 1];
      if (h.height <= tipPrefix.height || h.timestamp <= tipPrefix.timestamp) {
        fail("E_SUFFIX_ORDER", "Suffix[0] must strictly follow prefix[-1]");
      }
    } else {
      const prev = suffix[j - 1];
      if (h.height !== prev.height + 1) {
        fail("E_SUFFIX_HEIGHT_GAP", `Non-contiguous suffix height at ${h.height}`);
      }
      if (h.parent_id_hex.toLowerCase() !== prev.id_hex.toLowerCase()) {
        fail("E_SUFFIX_LINK_BROKEN", `Broken suffix parentId at height ${h.height}`);
      }
      if (h.timestamp <= prev.timestamp) {
        fail("E_SUFFIX_TIMESTAMP", `Non-monotonic suffix timestamp at height ${h.height}`);
      }
    }
    verifiedMeta.set(meta.idHex, meta);
    cumulativeWork += meta.difficulty;
  }

  // 3. Verify cryptographic ancestry spine across Pi + [Suffix[0]]:
  //    Every jump that is not a direct parentId link MUST carry a valid Extension Merkle proof
  //    against `curr.extension_hash_hex`, AND if level >= 1 (to non-genesis), target must have PoW level >= mu.
  const proofLookup = new Map();
  for (const ip of interlinkProofs) {
    if (ip && typeof ip.from_header_id_hex === "string" && typeof ip.to_header_id_hex === "string") {
      proofLookup.set(
        `${ip.from_header_id_hex.toLowerCase()}->${ip.to_header_id_hex.toLowerCase()}`,
        ip,
      );
    }
  }
  const spine = [...prefix, suffix[0]];
  for (let i = 1; i < spine.length; i++) {
    const prev = spine[i - 1];
    const curr = spine[i];
    if (
      curr.height === prev.height + 1 &&
      curr.parent_id_hex.toLowerCase() === prev.id_hex.toLowerCase()
    ) {
      continue;
    }
    const key = `${curr.id_hex.toLowerCase()}->${prev.id_hex.toLowerCase()}`;
    const ip = proofLookup.get(key);
    if (!ip) {
      fail("E_INTERLINK_MISSING", `Missing Extension interlink proof for jump ${curr.height} -> ${prev.height}`);
    }
    const jumpLevel = Number(ip.level);
    if (!Number.isInteger(jumpLevel) || jumpLevel < 0 || jumpLevel > 255) {
      fail("E_INTERLINK_LEVEL_INVALID", "Invalid interlink level index");
    }
    if (prev.height > 0) {
      const targetMeta = verifiedMeta.get(prev.id_hex.toLowerCase());
      if (!targetMeta || jumpLevel < 1 || targetMeta.level < jumpLevel) {
        fail("E_INTERLINK_LEVEL_INVALID", `Target block ${prev.height} lacks PoW level ${jumpLevel}`);
      }
    } else if (jumpLevel !== 0) {
      fail("E_INTERLINK_LEVEL_INVALID", "Genesis pointer must use interlink level 0");
    }
    if (
      !verifyExtensionInterlinkProof(
        curr.extension_hash_hex,
        jumpLevel,
        prev.id_hex,
        ip,
      )
    ) {
      fail("E_INTERLINK_MERKLE_INVALID", `Extension Merkle branch invalid at height ${curr.height}`);
    }
  }

  // 4. Verify KMZ superchain bestArg(Pi, m) score & minimum cumulative work
  let maxLevel = 0;
  for (let i = 1; i < prefix.length; i++) {
    const lv = verifiedMeta.get(prefix[i].id_hex.toLowerCase()).level;
    if (lv > maxLevel) maxLevel = lv;
  }
  let bestScore = 0;
  for (let mu = 0; mu <= maxLevel; mu++) {
    let count = 0;
    for (let i = 1; i < prefix.length; i++) {
      if (verifiedMeta.get(prefix[i].id_hex.toLowerCase()).level >= mu) count++;
    }
    if (count >= m) {
      const score = count * (1 << Math.min(mu, 30));
      if (score > bestScore) bestScore = score;
    }
  }
  const minScore = Number(policy.min_nipopow_score ?? m);
  if (bestScore < minScore) {
    fail("E_INSUFFICIENT_WORK", `KMZ NiPoPoW score ${bestScore} < policy minimum ${minScore}`);
  }
  if (policy.min_cumulative_work !== undefined && policy.min_cumulative_work !== null) {
    const minWork = BigInt(policy.min_cumulative_work);
    if (cumulativeWork < minWork) {
      fail("E_INSUFFICIENT_WORK", "Verified cumulative PoW work below policy threshold");
    }
  }

  // 5. Verify `l1_boot_anchor` Scorex AVL+ `stateRoot` UTXO box inclusion & `state_receipt/2` parity
  const anchorProof = proof.anchor_proof;
  if (!anchorProof || typeof anchorProof !== "object") {
    fail("E_ANCHOR_MISSING", "Missing anchor_proof for l1_boot_anchor verification");
  }
  const tipHeader = suffix[suffix.length - 1];
  const tipHeight = tipHeader.height;
  const anchorHeight = Number(anchorProof.anchor_height);
  const anchorHeader = suffix.find(h => h.height === anchorHeight);
  if (!anchorHeader) {
    fail("E_ANCHOR_NOT_IN_SUFFIX", "l1_boot_anchor header must reside within verified suffix");
  }
  if (anchorHeader.id_hex.toLowerCase() !== String(anchorProof.anchor_block_hash || "").toLowerCase()) {
    fail("E_ANCHOR_HASH_MISMATCH", "Anchor header ID does not match anchor_block_hash");
  }
  const confirmations = tipHeight - anchorHeight;
  const minConfs = Number(policy.min_confirmations ?? 2);
  if (confirmations < minConfs) {
    fail("E_INSUFFICIENT_CONFIRMATIONS", `Anchor has ${confirmations} suffix confirmations, need ${minConfs}`);
  }
  const maxAge = Number(policy.max_anchor_age_blocks ?? 30);
  if (maxAge >= 0 && confirmations > maxAge) {
    fail("E_ANCHOR_STALE", `Anchor age ${confirmations} blocks exceeds max_anchor_age_blocks=${maxAge}`);
  }

  const parsedVault = parseAndVerifyVaultBox(
    anchorProof.vault_box_id_hex,
    anchorProof.vault_box_bytes_hex,
  );
  const rawVaultBytes = fromHex(anchorProof.vault_box_bytes_hex, 185, "E_VAULT_BOX_MISMATCH");
  if (
    !verifyScorexAvlLookupProof(
      anchorHeader.state_root_hex,
      anchorProof.vault_box_id_hex,
      rawVaultBytes,
      anchorProof.avl_proof,
    )
  ) {
    fail("E_STATEROOT_PROOF_INVALID", "Scorex AVL+ UTXO inclusion proof failed against anchor stateRoot");
  }

  if (
    policy.expected_vault_nft_id &&
    parsedVault.vaultNftIdHex !== String(policy.expected_vault_nft_id).toLowerCase()
  ) {
    fail("E_VAULT_BOX_MISMATCH", "Vault singleton NFT ID does not match pinned policy");
  }
  if (
    policy.expected_bank_pubkey_hex &&
    parsedVault.bankHotPubkeyHex !== String(policy.expected_bank_pubkey_hex).toLowerCase()
  ) {
    fail("E_HOTKEY_MISMATCH", "Vault R4 bankHotPk does not match pinned bank key");
  }

  const sr = bundle.state_receipt;
  if (sr != null) {
    if (sr.schema !== "valun-tee-state-receipt/2" || sr.l1_anchor_verified !== true) {
      fail("E_STATE_RECEIPT_SCHEMA", "Expected verified valun-tee-state-receipt/2");
    }
    if (String(sr.l1_vault_nft_id || "").toLowerCase() !== parsedVault.vaultNftIdHex) {
      fail("E_VAULT_BOX_MISMATCH", "state_receipt l1_vault_nft_id diverges from stateRoot Vault box");
    }
    if (String(sr.peer_pubkey_hex || "").toLowerCase() !== parsedVault.bankHotPubkeyHex) {
      fail("E_HOTKEY_MISMATCH", "state_receipt peer_pubkey_hex diverges from L1 Vault R4 bankHotPk");
    }
    if (String(sr.l1_vault_r8_hex || "").toLowerCase() !== parsedVault.vaultR8Hex) {
      fail("E_L1_STATE_ROLLBACK", "state_receipt l1_vault_r8_hex diverges from L1 Vault R8");
    }
    const srRoot32 = String(sr.state_root_hex || "").toLowerCase().slice(0, 64);
    if (parsedVault.vaultR8Hex === "00".repeat(32)) {
      if (srRoot32 !== EMPTY_AVL_DIGEST_HEX32) {
        fail("E_L1_STATE_ROLLBACK", "Genesis zero R8 requires empty Scorex AVL+ state_root_hex");
      }
    } else if (srRoot32 !== parsedVault.vaultR8Hex) {
      fail("E_L1_STATE_ROLLBACK", "Attested state_root_hex diverges from L1 Vault R8");
    }
    if (
      Number(sr.l1_anchor_height) !== anchorHeight ||
      String(sr.l1_anchor_block_hash || "").toLowerCase() !== anchorHeader.id_hex.toLowerCase()
    ) {
      fail("E_ANCHOR_HASH_MISMATCH", "state_receipt anchor height/hash diverges from verified suffix header");
    }
  }

  const verifyMs = performance.now() - tStart;
  return {
    ok: true,
    zero_rpc: true,
    tip_height: tipHeight,
    tip_block_hash: tipHeader.id_hex.toLowerCase(),
    anchor_height: anchorHeight,
    anchor_block_hash: anchorHeader.id_hex.toLowerCase(),
    confirmations,
    prefix_headers: prefix.length,
    suffix_headers: suffix.length,
    nipopow_score: bestScore,
    cumulative_work: cumulativeWork.toString(),
    vault_box: parsedVault,
    verify_ms: Number(verifyMs.toFixed(3)),
  };
}

/**
 * Convert a Zero-RPC NiPoPoW verification receipt directly into the `{ liveVault, liveChainHeight, liveBlockHash }`
 * policy inputs expected by `enclave/verify_attestation_browser.js` — eliminating the Explorer/Node RPC call.
 */
export function toBrowserAttestationLiveVault(verifiedNipopow) {
  if (!verifiedNipopow || verifiedNipopow.ok !== true) {
    fail("E_UNVERIFIED_PROOF", "Valid verifiedNipopow output required");
  }
  return {
    liveVault: {
      vault_nft_id: verifiedNipopow.vault_box.vaultNftIdHex,
      bank_hot_pubkey: verifiedNipopow.vault_box.bankHotPubkeyHex,
      avl_digest_r8: verifiedNipopow.vault_box.vaultR8Hex,
      anchor_block_hash: verifiedNipopow.anchor_block_hash,
      best_block_id: verifiedNipopow.tip_block_hash,
    },
    liveChainHeight: verifiedNipopow.tip_height,
    liveBlockHash: verifiedNipopow.anchor_block_hash,
  };
}

/**
 * KMZ Lowest-Common-Ancestor (LCA) NiPoPoW superchain comparator (`>= m` suffix/level predicate).
 * Returns `1` if `bundleA` beats `bundleB`, `-1` if `bundleB` beats `bundleA`, `0` on tie.
 */
export function compareNipopowProofs(bundleA, bundleB, overridePolicy = null) {
  const resA = verifyNipopowAndL1BootAnchor(bundleA, overridePolicy);
  const resB = verifyNipopowAndL1BootAnchor(bundleB, overridePolicy);
  if (resA.nipopow_score !== resB.nipopow_score) {
    return resA.nipopow_score > resB.nipopow_score ? 1 : -1;
  }
  const wA = BigInt(resA.cumulative_work);
  const wB = BigInt(resB.cumulative_work);
  if (wA === wB) return 0;
  return wA > wB ? 1 : -1;
}

// ---------------------------------------------------------------------------
// Node CLI Entrypoint (`--verify <bundle.json>` | `--selftest`)
// ---------------------------------------------------------------------------

async function runCli(argv) {
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const url = await import("node:url");
  const cp = await import("node:child_process");

  if (argv[0] === "--verify" && argv[1]) {
    const raw = JSON.parse(fs.readFileSync(argv[1], "utf8"));
    try {
      const res = verifyNipopowAndL1BootAnchor(raw);
      console.log(JSON.stringify(res));
      process.exit(0);
    } catch (err) {
      console.log(
        JSON.stringify({
          ok: false,
          error_code: err.code || "E_UNKNOWN",
          message: err.message,
        }),
      );
      process.exit(2);
    }
  }

  if (argv[0] === "--selftest") {
    const here = path.dirname(url.fileURLToPath(import.meta.url));
    const builderPath = path.resolve(here, "..", "valun_core", "nipopow_builder.py");
    const tmpFixture = path.join(os.tmpdir(), `.valun-nipopow-selftest-${process.pid}-${Date.now()}.json`);
    try {
      const pyBin = process.env.PYTHON || "python";
      cp.execFileSync(pyBin, [builderPath, "--out", tmpFixture], {
        stdio: "pipe",
      });
      const baseBundle = JSON.parse(fs.readFileSync(tmpFixture, "utf8"));

      // Warm + benchmark 25 iterations of pure-JS zero-RPC verification
      const samples = [];
      let validOut = null;
      for (let iter = 0; iter < 25; iter++) {
        const t0 = performance.now();
        validOut = verifyNipopowAndL1BootAnchor(baseBundle);
        samples.push(performance.now() - t0);
      }
      samples.sort((a, b) => a - b);
      const medianMs = samples[Math.floor(samples.length / 2)];

      const flipHex = (h, idx = 0) => {
        const b = fromHex(h);
        b[idx % b.length] ^= 0x01;
        return toHex(b);
      };
      const clone = obj => JSON.parse(JSON.stringify(obj));

      const recomputeHdrId = hdr => {
        const wo = serializeHeaderWithoutPow(hdr);
        const pk = fromHex(hdr.miner_pk_hex, 33);
        const nc = fromHex(hdr.nonce_hex, 8);
        hdr.id_hex = toHex(blake2b256(concatBytes(wo, pk, nc)));
      };

      const negativeVectors = [
        ["forged_pow_nonce", b => {
          // Loop until a forged nonce actually fails Autolykos2 target even with recomputed header ID
          const tip = b.proof.suffix[b.proof.suffix.length - 1];
          for (let c = 1; c < 64; c++) {
            const cand = clone(tip);
            const nb = fromHex(cand.nonce_hex, 8);
            nb[7] = (nb[7] + c) & 0xff;
            cand.nonce_hex = toHex(nb);
            recomputeHdrId(cand);
            try {
              verifyAutolykos2Header(cand, b.policy.autolykos_n);
            } catch (e) {
              if (e.code === "E_POW_INVALID") {
                Object.assign(tip, cand);
                return;
              }
            }
          }
        }],
        ["forged_header_payload", b => { b.proof.suffix[0].timestamp += 500; }],
        ["wrong_genesis_id", b => { b.policy.genesis_id = flipHex(b.policy.genesis_id, 0); }],
        ["tampered_interlink_merkle", b => { b.proof.interlink_proofs[0].siblings[0].hash_hex = flipHex(b.proof.interlink_proofs[0].siblings[0].hash_hex, 2); }],
        ["invalid_interlink_level", b => { b.proof.interlink_proofs[0].level = 99; }],
        ["broken_suffix_parent", b => { b.proof.suffix[b.proof.suffix.length - 1].parent_id_hex = flipHex(b.proof.suffix[b.proof.suffix.length - 1].parent_id_hex, 1); }],
        ["suffix_height_gap", b => { b.proof.suffix[b.proof.suffix.length - 1].height += 3; }],
        ["insufficient_cumulative_work", b => { b.policy.min_cumulative_work = (BigInt(validOut.cumulative_work) * 50n).toString(); }],
        ["insufficient_nipopow_score", b => { b.policy.min_nipopow_score = validOut.nipopow_score * 50 + 100; }],
        ["insufficient_confirmations", b => { b.policy.min_confirmations = 10; }],
        ["stale_anchor", b => { b.policy.max_anchor_age_blocks = 1; }],
        ["anchor_outside_suffix", b => { b.proof.anchor_proof.anchor_height = 999999; }],
        ["wrong_stateroot_avl_branch", b => {
          b.proof.anchor_proof.avl_proof.path[0].sibling_hex = flipHex(b.proof.anchor_proof.avl_proof.path[0].sibling_hex, 0);
        }],
        ["tampered_vault_box_bytes", b => { b.proof.anchor_proof.vault_box_bytes_hex = flipHex(b.proof.anchor_proof.vault_box_bytes_hex, 50); }],
        ["state_receipt_r8_rollback", b => {
          b.state_receipt.l1_vault_r8_hex = flipHex(b.state_receipt.l1_vault_r8_hex, 3);
          b.state_receipt.state_root_hex = b.state_receipt.l1_vault_r8_hex + "00";
        }],
      ];

      let rejected = 0;
      const codes = {};
      for (const [label, mutate] of negativeVectors) {
        const candidate = clone(baseBundle);
        mutate(candidate);
        let failed = false;
        try {
          verifyNipopowAndL1BootAnchor(candidate);
        } catch (err) {
          if (err instanceof NipopowVerificationError) {
            failed = true;
            rejected++;
            codes[label] = err.code;
          }
        }
        if (!failed) {
          throw new Error(`Negative vector ${label} unexpectedly passed!`);
        }
      }

      const adapterOut = toBrowserAttestationLiveVault(validOut);
      if (adapterOut.liveVault.vault_nft_id !== baseBundle.policy.expected_vault_nft_id) {
        throw new Error("Browser adapter liveVault mismatch");
      }

      try {
        fs.unlinkSync(tmpFixture);
      } catch {}
      console.log(
        JSON.stringify({
          ok: true,
          compact_wire_bytes: baseBundle.metrics.compact_wire_bytes,
          median_verify_ms: Number(medianMs.toFixed(3)),
          min_verify_ms: Number(samples[0].toFixed(3)),
          negative_tests_rejected: rejected,
          error_codes: codes,
        }),
      );
      process.exit(0);
    } finally {
      try {
        fs.unlinkSync(tmpFixture);
      } catch {}
    }
  }
}

if (typeof process !== "undefined" && process.argv?.[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop())) {
  runCli(process.argv.slice(2));
}
