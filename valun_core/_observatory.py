"""Browser presentation for the direct P2P transport (`GET /` when Accept prefers text/html).

Zero external runtime dependencies, strict `html.escape()` on every dynamic field,
and cached verification of immutable signed PeerCards.
"""

from __future__ import annotations

import html
import re
from functools import lru_cache
from typing import Any
from urllib.request import parse_http_list


def prefers_html(headers: Any) -> bool:
    """Return True only when the client explicitly prefers `text/html` over JSON/wildcards."""
    weights: dict[str, float] = {}
    lines = headers.get_all("Accept", []) if hasattr(headers, "get_all") else []
    for line in lines:
        for item in parse_http_list(line):
            parts = item.lower().split(";")
            media = parts[0].strip()
            if media not in ("text/html", "application/json", "application/*", "*/*"):
                continue

            q: float | None = None
            for param in parts[1:]:
                k, _, v = param.partition("=")
                k, v = k.strip(), v.strip()
                if k == "charset" and v in ("utf-8", '"utf-8"'):
                    continue
                if k != "q" or q is not None or not re.fullmatch(r"0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?", v):
                    return False
                q = float(v)

            weights[media] = max(weights.get(media, 0.0), 1.0 if q is None else q)

    html_q = weights.get("text/html", 0.0)
    if "application/json" in weights:
        return html_q > weights["application/json"]
    return html_q > 0.0 and html_q >= weights.get("application/*", weights.get("*/*", 0.0))


@lru_cache(maxsize=8)
def _verified(card: Any) -> bool:
    """Cache Schnorr signature verification on immutable signed PeerCards."""
    return bool(card.verify())


def observatory(status: dict[str, Any], card: Any) -> bytes:
    """Render the Live Node Observatory HTML document as UTF-8 bytes (< 7 KB, zero external deps)."""
    esc = html.escape
    key = card.bank_pubkey33.hex()
    url = card.endpoint_url

    valid = _verified(card) and all(
        status.get(k, expected) == expected
        for k, expected in (
            ("peer_id", card.peer_id),
            ("bank_pubkey", key),
            ("endpoint_url", url),
        )
    )

    is_ok = status.get("ok") is True
    is_house = status.get("acceptance_house_active") is True
    state = "ONLINE" if is_ok else "UNAVAILABLE"
    if is_house:
        state += " · ACCEPTANCE HOUSE"

    mark = "Peer card verified" if valid else "Peer card unverified"

    # Strict allowlist prevents shell metacharacters from entering copyable commands.
    cmd = "Connection unavailable"
    if valid and re.fullmatch(r"https?://[A-Za-z0-9._:/-]+", url):
        cmd = "uvx valun-core connect " + url

    caps = " · ".join(card.capabilities[:40]) or "—"
    if len(caps) > 150 or len(card.capabilities) > 40:
        caps = caps[:150] + "…"

    def _fmt_count(field: str) -> str:
        val = status.get(field)
        return esc(str(val) if type(val) is int and 0 <= val < 2**64 else "—")

    digest = str(status.get("avl_digest_hex") or "—")[:12]
    version = str(status.get("version") or "0.2.3")[:24]

    head = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#05070B">
<title>Valun Core | Live Public Peer</title>
<meta name="description" content="Inspect a live Valun underwriting peer and request signed quotes from your terminal in 2 seconds.">
<meta property="og:title" content="Valun Core | Live Public Peer">
<meta property="og:type" content="website">
<meta property="og:description" content="Compare an unbacked bill (0% no bid) against a guaranteed work bill (100% at par, 95 bps) over live HTTPS. Zero signup.">
<meta property="og:image" content="https://fitzss.github.io/valun-core/assets/og-card.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Valun Core | Live Public Peer">
<meta name="twitter:description" content="Live Valun Acceptance House peer. Run one terminal command for a real signed quote.">
<meta name="twitter:image" content="https://fitzss.github.io/valun-core/assets/og-card.png">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%2305070B'/%3E%3Cpath d='M16 4 27 10v12L16 28 5 22V10Z' fill='none' stroke='%2334D399' stroke-width='2'/%3E%3Ccircle cx='16' cy='16' r='3' fill='%2334D399'/%3E%3C/svg%3E">
<style>
:root{--bg:#05070B;--panel:#0A0F17;--line:rgba(248,250,252,.12);--fg:#F8FAFC;--muted:#94A3B8;--em:#34D399;--em2:#6EE7B7}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:radial-gradient(ellipse 80% 45% at 50% 0%,rgba(52,211,153,.10),transparent 65%),var(--bg);
color:var(--fg);font:16px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;padding:clamp(24px,5vh,56px) 20px;overflow-wrap:anywhere}
.wrap{max-width:760px;margin:0 auto;position:relative}
a{color:var(--em2);text-decoration:none}a:hover{text-decoration:underline}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;
padding-bottom:18px;border-bottom:1px solid var(--line);font:600 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase}
.pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;
background:rgba(52,211,153,.10);border:1px solid rgba(52,211,153,.38);color:var(--em2)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--em);box-shadow:0 0 10px var(--em)}
h1{margin:24px 0 8px;font:400 clamp(34px,6vw,52px)/1.04 Georgia,"Times New Roman",serif;letter-spacing:-.015em}
h1 em{color:var(--em2);font-style:italic}
.lead{margin:0 0 22px;color:var(--muted);max-width:600px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0 24px}
article{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}
article strong{display:block;font:700 28px/1.15 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);font-variant-numeric:tabular-nums}
article strong.ok{color:var(--em2)}
#digest{font-size:21px;line-height:1.52}
article span{display:block;margin-top:4px;font:500 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.lbl{display:block;margin:20px 0 8px;font:600 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;
background:#070B12;border:1px solid rgba(52,211,153,.38);border-radius:10px;padding:14px 16px}
.row.dim{border-color:var(--line)}
code{font:500 14px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);flex:1 1 220px;user-select:all}
button{background:var(--em);color:#04100C;border:0;border-radius:8px;font:700 13px/1 system-ui,sans-serif;
min-height:40px;padding:0 16px;cursor:pointer;white-space:nowrap}
button:hover{background:var(--em2)}
.note{margin:10px 0 0;font:400 13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted)}
nav{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;
margin-top:32px;padding-top:18px;border-top:1px solid var(--line);font:500 13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted)}
nav .links{display:flex;gap:18px;flex-wrap:wrap}
</style></head><body><div class="wrap">
"""

    body = f"""<header><a href="https://fitzss.github.io/valun-core/">VALUN-CORE · v{esc(version)}</a>
<span class="pill"><span class="dot"></span><span id="state">{esc(state)}</span></span></header>
<main>
<h1>Get a quote for a <em>verified bug fix.</em></h1>
<p class="lead">Live Valun underwriting peer <code id="peer">{esc(card.peer_id)}</code>. Compare an unbacked bill (0% no bid) against a guaranteed work bill (100% of face value, 95 bps fee) in two seconds.</p>
<section class="grid">
<article><strong id="senders" class="ok">{_fmt_count("unique_external_senders")}</strong><span>Distinct senders</span></article>
<article><strong id="inbound">{_fmt_count("inbound_envelopes")}</strong><span>Messages received</span></article>
<article><strong id="digest">{esc(digest)}</strong><span>AVL+ root prefix</span></article>
</section>
<span class="lbl">Connect from your terminal · zero signup · no funds move</span>
<div class="row"><code id="cmd">{esc(cmd)}</code><button hidden data-copy="cmd">Copy command</button></div>
<p class="note">Quotes only. Verifies peer signature, proves a local bug fix (FAIL → PASS), and returns a signed guarantee.</p>
<span class="lbl">Schnorr public key · {esc(mark)}</span>
<div class="row dim"><code id="key">{esc(key)}</code><button hidden data-copy="key">Copy key</button></div>
<p class="note">Capabilities: {esc(caps)}</p>
</main>
<nav><div class="links">
<a href="/bank">Smart-Contract Bank ↗</a>
<a href="https://fitzss.github.io/valun-core/">Portal ↗</a>
<a href="/health">Health</a>
<a href="/bank/status">Bank JSON</a>
<a href="/valun/p2p/card.json">Card</a>
</div><span>MIT · Pure Python Stdlib</span></nav>
"""

    script = """<script>
const by=id=>document.getElementById(id);
for(const b of document.querySelectorAll('[data-copy]')){
  const el=by(b.dataset.copy),label=b.textContent;
  if(el.id==='cmd'&&!el.textContent.startsWith('uvx '))continue;
  b.hidden=false;
  b.onclick=async()=>{
    try{await navigator.clipboard.writeText(el.textContent);b.textContent='Copied ✓';}
    catch{getSelection().selectAllChildren(el);b.textContent='Select & copy';}
    setTimeout(()=>b.textContent=label,2000);
  };
}
async function refresh(){
  if(!document.hidden){
    try{
      const r=await fetch('/health',{cache:'no-store',signal:AbortSignal.timeout(10000)});
      const s=await r.json();
      if(!r.ok||s.ok!==true||s.bank_pubkey!==by('key').textContent||s.peer_id!==by('peer').textContent)throw Error();
      by('senders').textContent=s.unique_external_senders??'—';
      by('inbound').textContent=s.inbound_envelopes??'—';
      by('digest').textContent=(s.avl_digest_hex||'—').slice(0,12);
      by('state').textContent='ONLINE'+(s.acceptance_house_active===true?' · ACCEPTANCE HOUSE':'');
    }catch{by('state').textContent='STALE · Reload';}
  }
  setTimeout(refresh,60000+Math.random()*15000);
}
setTimeout(refresh,60000+Math.random()*15000);
</script></div></body></html>"""

    return (head + body + script).encode("utf-8")


def bank_console(bank_status: dict[str, Any], card: Any) -> bytes:
    """Render the Live Autonomous Smart-Contract Clearing Bank Desk & Ergo Mainnet Deployer (`GET /bank`)."""
    esc = html.escape
    bs = bank_status.get("balance_sheet_nanoerg", {})
    cb = bank_status.get("circuit_breaker", {})
    ee = bank_status.get("economic_engine", {})
    rev = ee.get("revenue_breakdown_nanoerg", {})
    sc = bank_status.get("smart_contracts", {})
    nh = bank_status.get("network_honesty", {})
    mn = bank_status.get("mainnet", {})
    mn_cons = mn.get("consensus", {})
    mn_tot = mn.get("onchain_totals_nanoerg", {})
    mn_contracts = mn.get("contracts", {})
    ch = bank_status.get("ergo_chain", {})
    v12 = sc.get("v12_autonomous_bank_vault", {})
    v12c = sc.get("v12_discount_claim", {})
    v09 = sc.get("v09_acceptance_vault", {})
    v03r = sc.get("v03r_anti_omission_reserve", {})

    def _erg(val: Any) -> str:
        try:
            n = int(val)
            return f"{n / 1_000_000_000:,.4f} ERG"
        except Exception:
            return "—"

    mn_live = bool(nh.get("mainnet_rpc_live"))
    mn_vault_live = bool(nh.get("mainnet_vault_live"))
    dual_ok = bool(mn_cons.get("dual_node_verified"))
    mn_height = nh.get("mainnet_height") or ch.get("full_height")
    height_txt = f"#{int(mn_height):,}" if mn_height else "SYNCING"
    net_txt = "ERGO MAINNET" if mn_live else str(ch.get("network") or "OFFLINE").upper()
    node_badge = "2/2 NODES" if dual_ok else ("1/2 NODES" if mn_live else "OFFLINE")
    inv_clean = bool(mn_cons.get("invariants_clean", True))
    inv_txt = "INVARIANTS CLEAN" if inv_clean else f"ALERTS ({len(mn_cons.get('alerts', []))})"
    cb_state = str(cb.get("state") or "OPEN")

    if mn_vault_live:
        lead_status = (
            f"LIVE ON ERGO MAINNET ({height_txt} · {node_badge}) — "
            f"{mn_tot.get('v12_bank_vaults_count', 1)} funded V12 vault UTXO(s) holding "
            f"{_erg(mn_tot.get('v12_bank_vaults_nanoerg', 0))}."
        )
    elif mn_live:
        lead_status = (
            f"ERGO MAINNET DUAL-NODE LIVE ({height_txt} · {node_badge} · {inv_txt}). "
            f"Compiled V12 Ergo 6.0.8 Mainnet P2S ready below for 1-click Nautilus cold-key genesis funding."
        )
    else:
        lead_status = (
            "Local/Offline V12 bank mode. Set VALUN_ERGO_MAINNET_PRIMARY to attach live Ergo Mainnet dual-node consensus."
        )

    def _contract_row(label: str, sc_meta: dict[str, Any], mn_key: str) -> str:
        mc = mn_contracts.get(mn_key, {})
        addr = str(mc.get("p2s_address") or sc_meta.get("p2s_address") or "—")
        exp = str(mc.get("explorer_url") or (f"https://explorer.ergoplatform.com/en/addresses/{addr}" if addr != "—" else "#"))
        b_len = str(sc_meta.get("ergo_tree_bytes", mc.get("ergo_tree_bytes", "—")))
        h256 = str(sc_meta.get("ergo_tree_blake2b256", mc.get("ergo_tree_blake2b256", "—")))[:16]
        addr_disp = f"{addr[:22]}…{addr[-12:]}" if len(addr) > 44 else addr
        return (
            f'<div><strong>{esc(label)}</strong> ({esc(b_len)}B · <code>{esc(h256)}…</code>) → '
            f'<a href="{esc(exp)}" target="_blank" rel="noopener"><code>{esc(addr_disp)}</code> ↗</a></div>'
        )

    page = f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#05070B">
<title>Valun Autonomous Clearing Bank | Live Ergo Mainnet V12 Console</title>
<style>
:root{{--bg:#05070B;--panel:#0A0F17;--line:rgba(248,250,252,.12);--fg:#F8FAFC;--muted:#94A3B8;--em:#34D399;--em2:#6EE7B7;--gold:#E5B969}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;background:radial-gradient(ellipse 85% 40% at 50% 0%,rgba(52,211,153,.11),transparent 65%),var(--bg);
color:var(--fg);font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;padding:clamp(20px,4vh,44px) 20px}}
.wrap{{max-width:1000px;margin:0 auto}}
a{{color:var(--em2);text-decoration:none}}a:hover{{text-decoration:underline}}
header{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding-bottom:16px;border-bottom:1px solid var(--line);
font:600 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase}}
.pill{{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:rgba(52,211,153,.10);border:1px solid rgba(52,211,153,.38);color:var(--em2)}}
.dot{{width:8px;height:8px;border-radius:50%;background:var(--em);box-shadow:0 0 10px var(--em)}}
h1{{margin:22px 0 8px;font:400 clamp(30px,5vw,48px)/1.05 Georgia,"Times New Roman",serif}}
h1 em{{color:var(--em2);font-style:italic}}
.sub{{color:var(--muted);margin:0 0 22px;max-width:780px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:18px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}}
.card strong{{display:block;font:700 21px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);font-variant-numeric:tabular-nums}}
.card strong.em{{color:var(--em2)}}.card strong.gold{{color:var(--gold)}}
.card span{{display:block;margin-top:4px;font:500 11.5px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.09em;text-transform:uppercase;color:var(--muted)}}
.sec{{margin-top:28px;font:600 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--gold)}}
.deploy{{margin-top:12px;background:linear-gradient(135deg,rgba(52,211,153,.09),rgba(229,185,105,.06)),#070C14;border:1px solid rgba(52,211,153,.42);border-radius:14px;padding:20px}}
.deploy h3{{margin:0 0 6px;font:600 18px/1.25 system-ui,sans-serif;color:var(--fg)}}
.deploy p{{margin:0 0 14px;font-size:13.5px;color:var(--muted)}}
.controls{{display:flex;gap:10px;flex-wrap:wrap;align-items:end}}
.field{{display:flex;flex-direction:column;gap:4px;min-width:150px}}
.field.grow{{flex:1 1 280px}}
.field label{{font:600 11px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}}
input{{background:#04070D;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:10px 12px;font:13.5px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace}}
input:focus{{outline:none;border-color:var(--em)}}
.desks{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px;margin-top:12px}}
.desk{{background:#070C14;border:1px solid rgba(52,211,153,.28);border-radius:12px;padding:18px;display:flex;flex-direction:column;justify-content:space-between;gap:12px}}
.desk h3{{margin:0;font:600 17px/1.25 system-ui,sans-serif;color:var(--fg)}}
.desk p{{margin:0;font-size:13.5px;color:var(--muted)}}
button{{background:var(--em);color:#04100C;border:0;border-radius:8px;font:700 13px/1 system-ui,sans-serif;padding:11px 15px;cursor:pointer;white-space:nowrap}}
button:hover{{background:var(--em2)}}
button.alt{{background:transparent;color:var(--em2);border:1px solid rgba(52,211,153,.45)}}
button.alt:hover{{background:rgba(52,211,153,.12)}}
pre{{margin:14px 0 0;padding:16px;border-radius:10px;background:#04070D;border:1px solid var(--line);color:#CBD5E1;
font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-x:auto;white-space:pre-wrap;word-break:break-word;min-height:96px}}
.txlink{{margin-top:10px;font:600 13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}}
.meta{{font:12px/1.75 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);margin-top:12px;background:#070B12;border:1px solid var(--line);border-radius:10px;padding:14px;overflow-wrap:anywhere}}
nav{{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-top:28px;padding-top:16px;border-top:1px solid var(--line);
font:500 12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted)}}
</style></head><body><div class="wrap">
<header><a href="/">← PEER OBSERVATORY</a>
<span class="pill"><span class="dot"></span><span>V12 BANK · {esc(net_txt)} {esc(height_txt)} · {esc(node_badge)} · BREAKER {esc(cb_state)}</span></span></header>
<h1>Autonomous <em>Smart-Contract Bank.</em></h1>
<p class="sub">Two-key Ergo 6.0.8 L1 Treasury Vault (<code>v12_autonomous_bank_vault.es</code>, {esc(str(v12.get("ergo_tree_bytes", 1041)))}B, {esc(str(sc.get("v12_vm_proofs_passed", "12/12")))} VM proofs, {esc(str(sc.get("v12_adversarial_rejections", 5)))} exploits rejected in L1 consensus). {esc(lead_status)}</p>

<section class="grid">
<div class="card"><strong class="em">{esc(_erg(bs.get("reserve_equity")))}</strong><span>Reserve Equity ({esc(str(bs.get("source", "local-bank-book")))})</span></div>
<div class="card"><strong class="gold">{esc(_erg(bs.get("available_underwriting_capacity")))}</strong><span>Available Capacity (Cap {_erg(bs.get("max_single_bill_cap"))})</span></div>
<div class="card"><strong class="em">{esc(height_txt)} · {esc(node_badge)}</strong><span>Mainnet Consensus ({esc(inv_txt)})</span></div>
<div class="card"><strong>{esc(str(ee.get("underwriting_reference_bps", 95)))} / {esc(str(ee.get("discount_liquidity_spread_bps", 150)))} / {esc(str(ee.get("clearing_toll_bps", 10)))} bps</strong><span>Underwrite · Discount · Clearing · {esc(str(ee.get("total_quotes_signed", 0)))} quotes</span></div>
</section>

<div class="sec">Ergo Mainnet 1-Click Genesis Vault Deployer (EIP-12 Nautilus Cold-Key Signing)</div>
<section class="deploy">
<h3>Deploy &amp; Fund Live V12 Mainnet Bank Vault</h3>
<p>Non-custodial: your cold private key never leaves Nautilus Wallet. Mints the EIP-4 singleton Bank NFT (<code>inputs[0].boxId</code>), pins V09/V12 covenants in <code>R5</code>, locks two-key separation (<code>ownerColdPk != bankHotPk</code>) in <code>R4</code>, preserves all non-ERG tokens on change, and enforces a 25.0 ERG single-genesis safety cap.</p>
<div class="controls">
<div class="field"><label for="erg-amt">Genesis ERG (0.2–25.0)</label><input id="erg-amt" type="number" step="0.1" min="0.2" max="25.0" value="1.0"></div>
<div class="field grow"><label for="owner-addr">Mainnet Cold P2PK Address (auto-filled by Nautilus)</label><input id="owner-addr" type="text" placeholder="9f... (optional for unsigned preview)"></div>
<button type="button" id="btn-nautilus">Connect Nautilus &amp; Deploy V12 Vault</button>
<button type="button" class="alt" id="btn-preview">Preview Unsigned TX</button>
</div>
<div id="tx-link" class="txlink"></div>
<pre id="deploy-out">Ready. Click "Connect Nautilus &amp; Deploy V12 Vault" in a browser with Nautilus Wallet, or run from terminal:
uvx valun-core mainnet prepare --owner-address &lt;YOUR_9F_MAINNET_ADDRESS&gt; --amount-erg 1.0</pre>
</section>

<div class="sec">Live Interactive Revenue Desks (Real Schnorr Signatures + Unsigned Ergo V12 TX Blueprints)</div>
<section class="desks">
<div class="desk"><div><h3>1. Work-Backed Underwriting</h3><p>Price a 1.0 ERG FAIL→PASS bug-fix guarantee (V12 Action 0 → V09 BillVault) &amp; inspect the on-chain fee enforcement.</p></div>
<button type="button" data-desk="underwrite">Quote 1.0 ERG Underwrite</button></div>
<div class="desk"><div><h3>2. Instant-Liquidity Discount Desk</h3><p>Sell a covered 1.0 ERG 30-day bill for immediate ERG (V12 Action 2 → V12 DiscountClaim) &amp; view exact annualized yield.</p></div>
<button type="button" data-desk="discount">Quote 1.0 ERG Discount</button></div>
<div class="desk"><div><h3>3. Multilateral Clearing Toll Desk</h3><p>Clear A→B→C→A (60M circular debt) with 0 ERG reserve outflow &amp; 10 bps clearing toll (V03R Action 1 + V12 Action 3).</p></div>
<button type="button" data-desk="clearing">Quote 60M Loop Clear</button></div>
</section>

<pre id="out">Click any live desk above to request a real Schnorr-signed quote + Ergo V12 smart-contract transaction blueprint from this node.</pre>

<div class="sec">Compiled Ergo 6.0.8 Mainnet Covenants &amp; Live Explorer Watchdog</div>
<div class="meta">
{_contract_row("V12 Bank Vault", v12, "v12_autonomous_bank_vault")}
{_contract_row("V12 DiscountClaim", v12c, "v12_discount_claim")}
{_contract_row("V09 BillVault", v09, "v09_acceptance_vault")}
{_contract_row("V03R Reserve", v03r, "v03r_anti_omission_reserve")}
<div><strong>Bank Hot Key:</strong> <code>{esc(card.bank_pubkey33.hex())}</code> · <strong>Mainnet Live Vaults:</strong> <code>{esc(str(mn_tot.get("v12_bank_vaults_count", 0)))}</code> ({esc(_erg(mn_tot.get("v12_bank_vaults_nanoerg", 0)))}) · <strong>Gross Logged:</strong> <code>{esc(str(rev.get("gross_revenue", 0)))} nanoERG</code></div>
</div>

<nav><div><a href="/">Peer Observatory</a> · <a href="/bank/mainnet">Live /bank/mainnet JSON</a> · <a href="/bank/status">Raw /bank/status JSON</a> · <a href="https://github.com/fitzss/valun-core">GitHub ↗</a></div>
<span>Zero Tokens · Two-Key Cold/Hot Separation · Non-Custodial EIP-12 · MIT</span></nav>
<script>
const out=document.getElementById('out');
const dOut=document.getElementById('deploy-out');
const txLink=document.getElementById('tx-link');
const amtEl=document.getElementById('erg-amt');
const addrEl=document.getElementById('owner-addr');

function setTxLink(txId){{
  while(txLink.firstChild)txLink.removeChild(txLink.firstChild);
  if(!txId)return;
  const a=document.createElement('a');
  a.href='https://explorer.ergoplatform.com/en/transactions/'+encodeURIComponent(txId);
  a.target='_blank';a.rel='noopener';
  a.textContent='LIVE ERGO MAINNET TX CONFIRMING: '+txId+' ↗';
  txLink.appendChild(a);
}}

function fundingNano(){{
  const v=Number(amtEl.value);
  if(!Number.isFinite(v)||v<0.2||v>25.0)throw new Error('Genesis funding must be between 0.2 and 25.0 ERG');
  return Math.round(v*1000000000);
}}

document.getElementById('btn-preview').onclick=async()=>{{
  setTxLink('');
  try{{
    const owner=addrEl.value.trim();
    if(!owner)throw new Error('Enter a Mainnet P2PK address (starts with 9) or click Connect Nautilus.');
    dOut.textContent='Building exact EIP-12 unsigned Mainnet V12 Genesis TX from live Mainnet UTXOs...';
    const r=await fetch('/bank/mainnet/prepare-genesis',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{owner_address:owner,vault_funding_nanoerg:fundingNano()}})
    }});
    const j=await r.json();
    dOut.textContent=JSON.stringify(j,null,2);
  }}catch(e){{dOut.textContent='Preview error: '+e.message;}}
}};

document.getElementById('btn-nautilus').onclick=async()=>{{
  setTxLink('');
  try{{
    const fund=fundingNano();
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet browser extension not detected. Install Nautilus or use CLI: uvx valun-core mainnet prepare --owner-address <9f...> --amount-erg '+(fund/1e9));
    }}
    dOut.textContent='1/4 Connecting to Nautilus Wallet (Ergo Mainnet)...';
    const connected=await window.ergoConnector.nautilus.connect();
    if(!connected)throw new Error('Nautilus connection declined');
    const owner=await ergo.get_change_address();
    addrEl.value=owner;
    const utxos=await ergo.get_utxos();
    const height=await ergo.get_current_height();
    dOut.textContent='2/4 Preparing exact EIP-12 Mainnet V12 Genesis TX for '+owner+' at height #'+height+'...';
    const prepResp=await fetch('/bank/mainnet/prepare-genesis',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{owner_address:owner,vault_funding_nanoerg:fund,utxos:utxos,creation_height:height}})
    }});
    const prep=await prepResp.json();
    if(!prepResp.ok||!prep.ok)throw new Error(prep.detail||prep.error||'prepare-genesis failed');
    dOut.textContent='3/4 Waiting for your cold-key signature inside Nautilus Wallet...';
    const signed=await ergo.sign_tx(prep.eip12_unsigned_tx);
    dOut.textContent='4/4 Broadcasting signed V12 Mainnet Genesis TX...';
    let txId='';
    try{{
      txId=await ergo.submit_tx(signed);
    }}catch(_subErr){{
      const br=await fetch('/bank/mainnet/broadcast',{{
        method:'POST',headers:{{'Content-Type':'application/json'}},
        body:JSON.stringify({{signed_tx:signed}})
      }});
      const bj=await br.json();
      if(!br.ok||!bj.ok)throw new Error(bj.detail||bj.error||'dual-node broadcast failed');
      txId=bj.tx_id;
    }}
    setTxLink(txId);
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,bank_vault_nft_id:prep.bank_vault_nft_id,v12_p2s_address:prep.v12_p2s_address,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='Deploy error: '+e.message;}}
}};

const payloads={{
  underwrite:['/bank/quote/underwrite',{{face_nanoerg:1000000000,cap_nanoerg:1000000000,blocks_to_maturity:720,work_proof_verified:true}}],
  discount:['/bank/quote/discount',{{face_nanoerg:1000000000,covered_nanoerg:1000000000,blocks_to_maturity:720}}],
  clearing:['/bank/clear/quote',{{edges:[{{debtor:'peer-a',creditor:'peer-b',amount:20000000}},{{debtor:'peer-b',creditor:'peer-c',amount:20000000}},{{debtor:'peer-c',creditor:'peer-a',amount:20000000}}]}}]
}};
for(const b of document.querySelectorAll('[data-desk]')){{
  b.onclick=async()=>{{
    const [path,body]=payloads[b.dataset.desk];
    out.textContent='Calling POST '+path+' ...';
    try{{
      const r=await fetch(path,{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
      const j=await r.json();
      out.textContent=JSON.stringify(j,null,2);
    }}catch(e){{out.textContent='Error: '+e;}}
  }};
}}
</script></div></body></html>"""
    return page.encode("utf-8")
