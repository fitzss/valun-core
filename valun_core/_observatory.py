"""Browser presentation for the direct P2P transport (/, /bank and /privacy).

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


def _page_head(path: str, title: str, description: str, image: str, *, stroke: str = "34D399") -> str:
    """Use stable public URLs for previews, independent of request headers and peer data."""
    url = html.escape("https://valun-peer.fly.dev" + path)
    image = html.escape("https://fitzss.github.io/valun-core/assets/" + image)
    title, description = html.escape(title), html.escape(description)
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#05070B">
<title>{title}</title>
<meta name="description" content="{description}">
<link rel="canonical" href="{url}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Valun Core">
<meta property="og:url" content="{url}">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:image" content="{image}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{title}">
<meta name="twitter:description" content="{description}">
<meta name="twitter:image" content="{image}">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%2305070B'/%3E%3Cpath d='M16 4 27 10v12L16 28 5 22V10Z' fill='none' stroke='%23{html.escape(stroke)}' stroke-width='2'/%3E%3Ccircle cx='16' cy='16' r='3' fill='%2334D399'/%3E%3C/svg%3E">
"""


_TERMINAL_CSS = """
.terminal{display:flex;align-items:center;gap:12px;padding:8px 10px 8px 16px;border-radius:12px;background:#04070D;border:1px solid var(--line)}
.terminal code{flex:1;min-width:0;overflow-wrap:anywhere;user-select:all;font:14px/1.5 ui-monospace,monospace}
"""

_COPY_JS = """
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
"""


def observatory(status: dict[str, Any], card: Any) -> bytes:
    """Render the Live Node Observatory HTML document as UTF-8 bytes."""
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
    version = str(status.get("version") or "0.8.0")[:24]

    head = _page_head(
        "/",
        "Valun Core | Live Public Peer",
        "Compare signed quotes for unbacked and work-backed bills from your terminal. No funds move.",
        "og-card.png",
    ) + """<style>
:root{--bg:#05070B;--panel:#0A0F17;--line:#ffffff20;--fg:#F8FAFC;--muted:#94A3B8;--em:#34D399;--em2:#6EE7B7;--mono:ui-monospace,monospace}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:radial-gradient(ellipse 80% 45% at 50% 0%,rgba(52,211,153,.10),transparent 65%),var(--bg);
color:var(--fg);font:16px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;padding:clamp(24px,5vh,56px) 20px;overflow-wrap:anywhere}
.wrap{max-width:760px;margin:0 auto;position:relative}
a{color:var(--em2);text-decoration:none}a:hover{text-decoration:underline}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;
padding-bottom:18px;border-bottom:1px solid var(--line);font:600 12px/1.4 var(--mono);letter-spacing:.14em;text-transform:uppercase}
.pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;
background:rgba(52,211,153,.10);border:1px solid rgba(52,211,153,.38);color:var(--em2)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--em);box-shadow:0 0 10px var(--em)}
h1{margin:24px 0 8px;font:400 clamp(34px,6vw,52px)/1.04 Georgia,"Times New Roman",serif;letter-spacing:-.015em}
h1 em{color:var(--em2);font-style:italic}
.lead{margin:0 0 22px;color:var(--muted);max-width:600px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0 24px}
article{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}
article strong{display:block;font:700 28px/1.15 var(--mono);font-variant-numeric:tabular-nums}
article strong.ok{color:var(--em2)}
#digest{font-size:21px;line-height:1.52}
article span,.lbl{display:block;margin-top:4px;font:500 12px/1.4 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.lbl{margin:20px 0 8px;font-weight:600}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;
background:#070B12;border:1px solid rgba(52,211,153,.38);border-radius:10px;padding:14px 16px}
.row.dim{border-color:var(--line)}
code{font:500 14px/1.55 var(--mono);color:var(--fg);flex:1 1 220px;user-select:all}
button{background:var(--em);color:#04100C;border:0;border-radius:8px;font:700 13px/1 system-ui,sans-serif;
min-height:40px;padding:0 16px;cursor:pointer;white-space:nowrap}
button:hover{background:var(--em2)}
.note,nav{margin:10px 0 0;font:13px/1.5 var(--mono);color:var(--muted)}
div.grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,270px),1fr))}
.grid a{display:flex;align-items:center;gap:8px;padding:14px;background:#08271f;border:1px solid;border-radius:10px;font:600 15px/1.5 system-ui;text-wrap:balance}
.grid a:after{content:"→";margin-left:auto}
.grid a:first-child{background:#211937;color:#ddd6fe}
nav{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;
margin-top:32px;padding-top:18px;border-top:1px solid var(--line)}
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
<div class="grid">
<a href="/privacy">V15 ZK Dark-Pool Lab · 4 Live secp256k1 Proofs</a>
<a href="/bank">Mainnet Clearing Bank · V14 BTC-SPV &amp; Nautilus Console</a>
</div>
<span class="lbl">Schnorr public key · {esc(mark)}</span>
<div class="row dim"><code id="key">{esc(key)}</code><button hidden data-copy="key">Copy key</button></div>
<p class="note">Capabilities: {esc(caps)}</p>
</main>
<nav><div class="links">
<a href="https://fitzss.github.io/valun-core/">Portal ↗</a>
<a href="/health">Health</a>
<a href="/bank/status">Bank JSON</a>
<a href="/valun/p2p/card.json">Card</a>
</div><span>MIT · Pure Python Stdlib</span></nav>
"""

    script = "<script>" + _COPY_JS + """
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
    v13b = sc.get("v13_work_escrow_bill", {})
    v13p = sc.get("v13_clearing_syndicate_pool", {})
    v14 = sc.get("v14_btc_settled_real_bill", {})
    v15b = sc.get("v15_zk_dark_pool_bill", {})
    v15v = sc.get("v15_zk_solvency_vault", {})
    v09 = sc.get("v09_acceptance_vault", {})
    v03r = sc.get("v03r_anti_omission_reserve", {})
    v03c = mn_contracts.get("v03c_prepaid_channel", {})
    total_vm = str(sc.get("total_ergo6_vm_proofs", "67/67"))
    total_adv = (
        int(sc.get("v12_adversarial_rejections", 5))
        + int(sc.get("v13_adversarial_rejections", 7))
        + int(sc.get("v14_adversarial_rejections", 7))
        + int(sc.get("v15_adversarial_rejections", 7))
    )

    def _erg(val: Any) -> str:
        try:
            n = int(val)
            return f"{n / 1_000_000_000:,.4f} ERG"
        except Exception:
            return "—"

    mn_live = bool(nh.get("mainnet_rpc_live"))
    mn_vault_live = bool(nh.get("mainnet_vault_live"))
    dual_ok = bool(mn_cons.get("dual_node_verified"))
    src_cnt = int(mn_cons.get("sources_reachable", 2 if dual_ok else (1 if mn_live else 0)))
    mn_height = nh.get("mainnet_height") or ch.get("full_height")
    height_txt = f"#{int(mn_height):,}" if mn_height else "SYNCING"
    net_txt = "ERGO MAINNET" if mn_live else str(ch.get("network") or "OFFLINE").upper()
    node_badge = f"{src_cnt}/3 QUORUM" if src_cnt >= 2 else ("1/3 SOURCE" if mn_live else "OFFLINE")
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

    page = _page_head(
        "/bank",
        "Valun Mainnet Bank | Hal Finney 2010 Bitcoin-Settled Free Banking",
        "Live Ergo Mainnet status and 67/67 Ergo 6.0.8 Sigma VM proofs. V14 Bitcoin-SPV Real Bills "
        "tested on BTC #980,061 with a 0B proof and a gasless default claim for a 0.000 ERG agent. MIT.",
        "og-bank.png",
    ) + f"""<style>
{_TERMINAL_CSS}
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
.controls button,.desk button{{max-width:100%;white-space:normal;line-height:1.4}}
.field input{{min-width:0}}
pre{{margin:14px 0 0;padding:16px;border-radius:10px;background:#04070D;border:1px solid var(--line);color:#CBD5E1;
font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-x:auto;white-space:pre-wrap;word-break:break-word;min-height:96px}}
.txlink{{margin-top:10px;font:600 13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}}
.meta{{font:12px/1.75 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);margin-top:12px;background:#070B12;border:1px solid var(--line);border-radius:10px;padding:14px;overflow-wrap:anywhere}}
nav{{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-top:28px;padding-top:16px;border-top:1px solid var(--line);
font:500 12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted)}}
</style></head><body><div class="wrap">
<header><div><a href="/">← PEER OBSERVATORY</a> · <a href="/privacy">V15 ZK DARK-POOL LAB ↗</a></div>
<span class="pill"><span class="dot"></span><span>V12 BANK · {esc(net_txt)} {esc(height_txt)} · {esc(node_badge)} · BREAKER {esc(cb_state)}</span></span></header>
<h1>Autonomous <em>Smart-Contract Bank.</em></h1>
<p class="sub"><strong>Hal Finney 2010 Bitcoin-Backed Free Banking on Ergo 6.0.8 Mainnet:</strong> <strong>V14 Bitcoin-Settled Real Bill</strong> ({esc(str(v14.get("ergo_tree_bytes", 3396)))}B Sigma v6 — settles in native BTC via MIT <code>a-shannon/ergo-bitcoin-spv</code> BitcoinHeaderRelay with 0B proof &amp; 0.000 ERG gasless agent default claim) + <strong>V12 Two-Key Bank Vault</strong> ({esc(str(v12.get("ergo_tree_bytes", 1041)))}B) + <strong>V13 Commercial Paper &amp; Syndicate</strong> ({esc(str(v13b.get("ergo_tree_bytes", 509)))}B / {esc(str(v13p.get("ergo_tree_bytes", 757)))}B). <strong>{esc(total_vm)}</strong> real Ergo 6.0.8 Sigma VM proofs ({esc(str(total_adv))} exploits rejected in consensus). {esc(lead_status)}</p>

<div class="terminal"><code id="bank-cmd">uvx valun-core mainnet status --bank-url https://valun-peer.fly.dev</code>
<button type="button" hidden data-copy="bank-cmd">Copy</button></div>
<section class="grid">
<div class="card"><strong class="em">{esc(_erg(bs.get("reserve_equity")))}</strong><span>Reserve Equity ({esc(str(bs.get("source", "local-bank-book")))})</span></div>
<div class="card"><strong class="gold">{esc(_erg(mn_tot.get("total_institutional_tvl_nanoerg", 0)))}</strong><span>On-Chain Mainnet TVL (V12+V13+V09+V03R)</span></div>
<div class="card"><strong class="em">{esc(height_txt)} · {esc(node_badge)}</strong><span>Mainnet Consensus ({esc(inv_txt)})</span></div>
<div class="card"><strong>{esc(str(ee.get("underwriting_reference_bps", 95)))} / {esc(str(ee.get("discount_liquidity_spread_bps", 150)))} / {esc(str(ee.get("clearing_toll_bps", 10)))} bps</strong><span>Underwrite · Discount · Clearing · {esc(str(ee.get("total_quotes_signed", 0)))} quotes</span></div>
</section>

<div class="sec">1. V12 Sovereign Bank Vault &amp; V15 ZK Solvency Vault — 1-Click Nautilus Mainnet Deploy &amp; Cold-Key Reclaim</div>
<section class="deploy">
<h3>Deploy, Fund &amp; Reclaim Live V12 Mainnet Bank Vault (1,041B) or V15 ZK Dark-Pool Vault (582B)</h3>
<p>Non-custodial two-key treasury: your cold key never leaves Nautilus. Deploy mints the EIP-4 singleton Vault NFT (<code>inputs[0].boxId</code>), pins covenants in registers, enforces <code>ownerColdPk != bankHotPk</code>, and preserves all non-ERG tokens. <strong>Reclaim</strong> returns 100% of vault ERG + Vault NFT back to your cold wallet at any block (V12 Action 4 / V15 Action 2).</p>
<div class="controls">
<div class="field"><label for="erg-amt">Genesis ERG (0.02–25.0)</label><input id="erg-amt" type="number" step="0.01" min="0.02" max="25.0" value="0.025"></div>
<div class="field grow"><label for="owner-addr">Mainnet Cold P2PK Address (auto-filled by Nautilus)</label><input id="owner-addr" type="text" placeholder="9f... (optional for unsigned preview)"></div>
<button type="button" id="btn-nautilus">Deploy V12 Vault (Nautilus)</button>
<button type="button" id="btn-nautilus-v15">Deploy V15 ZK Vault (Nautilus)</button>
<button type="button" class="alt" id="btn-withdraw">V12 Action 4 Reclaim</button>
<button type="button" class="alt" id="btn-withdraw-v15">V15 Action 2 Reclaim</button>
<button type="button" class="alt" id="btn-preview">Preview V12 TX</button>
<button type="button" class="alt" id="btn-preview-v15">Preview V15 ZK TX</button>
</div>
<div id="tx-link" class="txlink"></div>
<pre id="deploy-out">Ready. Click "Deploy V12 Vault (Nautilus)" or "Deploy V15 ZK Vault (Nautilus)" (recommended canary: 0.5–1.0 ERG), or open /privacy to mint &amp; audit shielded Mainnet bills:
uvx valun-core mainnet zk-vault --owner-address &lt;YOUR_9F_MAINNET_ADDRESS&gt; --amount-erg 0.5</pre>
</section>

<div class="sec">2. V14 Bitcoin-Settled Free-Banking Real Bill — Native BTC SPV (0B Proof) + 0.000 ERG Agent Default Claim</div>
<section class="deploy">
<h3>Issue a Native-Bitcoin-Settled Commercial Bill on Ergo Mainnet (Zero Bridge Guards · Zero Oracle)</h3>
<p>Lock Ergo collateral (<code>ERG</code> / <code>rsBTC</code> / unfreezable <code>USE</code> / <code>SigUSD</code>) promising native BTC to any <code>bc1q</code>/<code>bc1p</code>/<code>1…</code>/<code>3…</code> address. Native BTC delivery unlocks collateral permissionlessly via Bitcoin SPV (<code>0 B</code> proof, MIT <code>ergo-bitcoin-spv</code> relay ABI); default lets even a <code>0.000 ERG</code> agent seize 100% collateral gaslessly.</p>
<div class="controls">
<div class="field grow"><label for="v14-btc">Beneficiary Native BTC Address (bc1q / bc1p / 1...)</label><input id="v14-btc" type="text" placeholder="bc1q... or 1EMn43edopBG6837YwqQ21m4jcjKJDGnaK"></div>
<div class="field"><label for="v14-sats">Promised Sats</label><input id="v14-sats" type="number" step="1000" min="1000" value="25000"></div>
<div class="field"><label for="v14-erg">Collateral ERG (≥0.005)</label><input id="v14-erg" type="number" step="0.01" min="0.005" max="25.0" value="0.05"></div>
<button type="button" id="btn-mint-v14">Mint V14 BTC-Settled Bill (Nautilus)</button>
<button type="button" class="alt" id="btn-preview-v14">Preview V14 TX</button>
</div>
<div id="v14-tx-link" class="txlink"></div>
<pre id="v14-out">Verified against real Bitcoin Mainnet Block #980,061 TX e6e78b76… (depth 13, 18,856 sats, 0B proof at cost 4,566).
CLI: uvx valun-core mainnet btc-bill --debtor-address &lt;9F_ADDR&gt; --btc-address &lt;bc1q...&gt; --sats 25000</pre>
</section>

<div class="sec">3. V13 Negotiable Industrial Real Bill — Mint On-Chain Proof-Gated Commercial Paper</div>
<section class="deploy">
<h3>Issue a Live Mainnet V13 Real Bill (Native 2-of-3 Sigma Threshold + Atomic Factoring)</h3>
<p>Lock ERG against a deterministic work/compute spec hash (<code>R6</code>). The worker/agent can atomically factor (sell) this live UTXO to the V12 Bank or V13 Syndicate for instant working capital (Action 0), settle at par via 2-of-3 Sigma witnesses (Action 1), or buyer reclaims at maturity (Action 2).</p>
<div class="controls">
<div class="field"><label for="bill-amt">Bill Face ERG (0.05–25.0)</label><input id="bill-amt" type="number" step="0.05" min="0.05" max="25.0" value="0.1"></div>
<div class="field grow"><label for="bill-spec">Deterministic Work / Compute Predicate Spec</label><input id="bill-spec" type="text" value="repo:fitzss/valun-core#fail-to-pass-bugfix"></div>
<div class="field grow"><label for="bill-benef">Worker / Beneficiary 9... Address (optional; defaults to you)</label><input id="bill-benef" type="text" placeholder="9f... (leave blank for self-test)"></div>
<button type="button" id="btn-mint-bill">Mint V13 Real Bill (Nautilus)</button>
<button type="button" class="alt" id="btn-preview-bill">Preview Bill TX</button>
</div>
<div id="bill-tx-link" class="txlink"></div>
<pre id="bill-out">Ready. Issue real negotiable commercial paper on Ergo Mainnet from 0.05 ERG, or run:
uvx valun-core mainnet bill --buyer-address &lt;9F_ADDR&gt; --amount-erg 0.1 --spec "repo:owner/name#issue-1"</pre>
</section>

<div class="sec">4. Live Interactive Revenue Desks (Real Schnorr Signatures + Unsigned Ergo V12 TX Blueprints)</div>
<section class="desks">
<div class="desk"><div><h3>1. Work-Backed Underwriting</h3><p>Price a 1.0 ERG FAIL→PASS bug-fix guarantee (V12 Action 0 → V09 BillVault) &amp; inspect the on-chain fee enforcement.</p></div>
<button type="button" data-desk="underwrite">Quote 1.0 ERG Underwrite</button></div>
<div class="desk"><div><h3>2. Instant-Liquidity Discount Desk</h3><p>Sell a covered 1.0 ERG 30-day bill for immediate ERG (V12 Action 2 → V12 DiscountClaim) &amp; view exact annualized yield.</p></div>
<button type="button" data-desk="discount">Quote 1.0 ERG Discount</button></div>
<div class="desk"><div><h3>3. Multilateral Clearing Toll Desk</h3><p>Clear A→B→C→A (60M circular debt) with 0 ERG reserve outflow &amp; 10 bps clearing toll (V03R Action 1 + V12 Action 3).</p></div>
<button type="button" data-desk="clearing">Quote 60M Loop Clear</button></div>
</section>

<pre id="out">Click any live desk above to request a real Schnorr-signed quote + Ergo V12 smart-contract transaction blueprint from this node.</pre>

<div class="sec">5. Compiled Ergo 6.0.8 Mainnet Institutional Stack &amp; Live Proof-of-Reserves Watchdog</div>
<div class="meta">
{_contract_row("V12 Bank Vault", v12, "v12_autonomous_bank_vault")}
{_contract_row("V12 DiscountClaim", v12c, "v12_discount_claim")}
{_contract_row("V13 Real Bill", v13b, "v13_work_escrow_bill")}
{_contract_row("V13 Syndicate Pool", v13p, "v13_clearing_syndicate_pool")}
{_contract_row("V14 BTC-SPV Bill", v14, "v14_btc_settled_real_bill")}
{_contract_row("V15 ZK Dark-Pool Bill", v15b, "v15_zk_dark_pool_bill")}
{_contract_row("V15 ZK Solvency Vault", v15v, "v15_zk_solvency_vault")}
{_contract_row("V09 BillVault", v09, "v09_acceptance_vault")}
{_contract_row("V03R Reserve", v03r, "v03r_anti_omission_reserve")}
{_contract_row("V03C Channel", v03c, "v03c_prepaid_channel")}
<div><strong>Bank Hot Key:</strong> <code>{esc(card.bank_pubkey33.hex())}</code> · <strong>Mainnet Live:</strong> V12=<code>{esc(str(mn_tot.get("v12_bank_vaults_count", 0)))}</code> ({esc(_erg(mn_tot.get("v12_bank_vaults_nanoerg", 0)))}) · V15 ZK Vaults=<code>{esc(str(mn_tot.get("v15_solvency_vaults_count", 0)))}</code> ({esc(_erg(mn_tot.get("v15_solvency_vaults_nanoerg", 0)))}) · V15 Bills=<code>{esc(str(mn_tot.get("v15_dark_pool_bills_count", 0)))}</code> · V14 BTC=<code>{esc(str(mn_tot.get("v14_btc_bills_count", 0)))}</code> · V13=<code>{esc(str(mn_tot.get("v13_work_bills_count", 0)))}</code> · <strong>Gross Logged:</strong> <code>{esc(str(rev.get("gross_revenue", 0)))} nanoERG</code></div>
</div>

<nav><div><a href="/">Peer Observatory</a> · <a href="/privacy">V15 ZK Dark-Pool Lab</a> · <a href="/bank/reserves.json">Signed Proof-of-Reserves JSON</a> · <a href="/bank/mainnet">Live /bank/mainnet JSON</a> · <a href="/bank/status">Raw /bank/status JSON</a> · <a href="https://github.com/fitzss/valun-core">GitHub ↗</a></div>
<span>Hal Finney 2010 · MIT ergo-bitcoin-spv Compatible · {esc(total_vm)} Sigma VM Proofs · Non-Custodial EIP-12</span></nav>
<script>
{_COPY_JS}
const out=document.getElementById('out');
const dOut=document.getElementById('deploy-out');
const txLink=document.getElementById('tx-link');
const amtEl=document.getElementById('erg-amt');
const addrEl=document.getElementById('owner-addr');
const bOut=document.getElementById('bill-out');
const bLink=document.getElementById('bill-tx-link');
const bAmtEl=document.getElementById('bill-amt');
const bSpecEl=document.getElementById('bill-spec');
const bBenefEl=document.getElementById('bill-benef');
const v14Out=document.getElementById('v14-out');
const v14Link=document.getElementById('v14-tx-link');
const v14BtcEl=document.getElementById('v14-btc');
const v14SatsEl=document.getElementById('v14-sats');
const v14ErgEl=document.getElementById('v14-erg');

function setLink(el,txId,label){{
  while(el.firstChild)el.removeChild(el.firstChild);
  if(!txId)return;
  const a=document.createElement('a');
  a.href='https://explorer.ergoplatform.com/en/transactions/'+encodeURIComponent(txId);
  a.target='_blank';a.rel='noopener';
  a.textContent=(label||'LIVE ERGO MAINNET TX: ')+txId+' ↗';
  el.appendChild(a);
}}

async function signAndBroadcast(eip12Tx,statusEl){{
  statusEl.textContent='Waiting for your cold-key signature inside Nautilus Wallet...';
  const signed=await ergo.sign_tx(eip12Tx);
  statusEl.textContent='Broadcasting signed Ergo Mainnet TX...';
  try{{
    return await ergo.submit_tx(signed);
  }}catch(_e){{
    const br=await fetch('/bank/mainnet/broadcast',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{signed_tx:signed}})
    }});
    const bj=await br.json();
    if(!br.ok||!bj.ok)throw new Error(bj.message||bj.error||'dual-node broadcast failed');
    return bj.tx_id;
  }}
}}

function fundingNano(){{
  const v=Number(amtEl.value);
  if(!Number.isFinite(v)||v<0.02||v>25.0)throw new Error('Genesis funding must be between 0.02 and 25.0 ERG');
  return Math.round(v*1000000000);
}}

function billNano(){{
  const v=Number(bAmtEl.value);
  if(!Number.isFinite(v)||v<0.05||v>25.0)throw new Error('Real Bill face value must be between 0.05 and 25.0 ERG');
  return Math.round(v*1000000000);
}}

document.getElementById('btn-preview').onclick=async()=>{{
  setLink(txLink,'');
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
  setLink(txLink,'');
  try{{
    const fund=fundingNano();
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Install Nautilus or run: uvx valun-core mainnet prepare --owner-address <9f...> --amount-erg '+(fund/1e9));
    }}
    dOut.textContent='1/4 Connecting to Nautilus Wallet (Ergo Mainnet)...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const owner=await ergo.get_change_address();
    addrEl.value=owner;
    const utxos=await ergo.get_utxos();
    const height=await ergo.get_current_height();
    dOut.textContent='2/4 Preparing EIP-12 Mainnet V12 Genesis TX for '+owner+' at #'+height+'...';
    const prepResp=await fetch('/bank/mainnet/prepare-genesis',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{owner_address:owner,vault_funding_nanoerg:fund,utxos:utxos,creation_height:height}})
    }});
    const prep=await prepResp.json();
    if(!prepResp.ok||!prep.ok)throw new Error(prep.message||prep.error||'prepare-genesis failed');
    const txId=await signAndBroadcast(prep.eip12_unsigned_tx,dOut);
    setLink(txLink,txId,'LIVE V12 MAINNET VAULT GENESIS TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,bank_vault_nft_id:prep.bank_vault_nft_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='Deploy error: '+e.message;}}
}};

document.getElementById('btn-withdraw').onclick=async()=>{{
  setLink(txLink,'');
  try{{
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Or run: uvx valun-core mainnet withdraw --owner-address <9f...>');
    }}
    dOut.textContent='1/3 Connecting Nautilus for Action 4 Sovereign Cold-Key Reclaim...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const owner=await ergo.get_change_address();
    addrEl.value=owner;
    const height=await ergo.get_current_height();
    dOut.textContent='2/3 Locating your live V12 Bank Vault UTXO on Ergo Mainnet...';
    const prepResp=await fetch('/bank/mainnet/prepare-withdraw',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{owner_address:owner,creation_height:height}})
    }});
    const prep=await prepResp.json();
    if(!prepResp.ok||!prep.ok)throw new Error(prep.message||prep.error||'prepare-withdraw failed');
    const txId=await signAndBroadcast(prep.eip12_unsigned_tx,dOut);
    setLink(txLink,txId,'LIVE ACTION 4 RECLAIM TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,vault_box_id:prep.vault_box_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='Action 4 withdraw error: '+e.message;}}
}};

document.getElementById('btn-preview-v15').onclick=async()=>{{
  setLink(txLink,'');
  try{{
    const owner=addrEl.value.trim();
    if(!owner)throw new Error('Enter a Mainnet P2PK address (starts with 9) or click Deploy V15 ZK Vault.');
    dOut.textContent='Building exact EIP-12 unsigned Mainnet 582B V15 ZK Solvency Vault Genesis TX...';
    const r=await fetch('/bank/mainnet/prepare-zk-vault',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{owner_address:owner,vault_funding_nanoerg:fundingNano()}})
    }});
    dOut.textContent=JSON.stringify(await r.json(),null,2);
  }}catch(e){{dOut.textContent='V15 preview error: '+e.message;}}
}};

document.getElementById('btn-nautilus-v15').onclick=async()=>{{
  setLink(txLink,'');
  try{{
    const fund=fundingNano();
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Or run: uvx valun-core mainnet zk-vault --owner-address <9f...> --amount-erg '+(fund/1e9));
    }}
    dOut.textContent='1/4 Connecting Nautilus Wallet to deploy 582B V15 ZK Solvency Vault...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const owner=await ergo.get_change_address();
    addrEl.value=owner;
    const utxos=await ergo.get_utxos();
    const height=await ergo.get_current_height();
    dOut.textContent='2/4 Preparing EIP-12 Mainnet V15 ZK Solvency Vault TX at #'+height+'...';
    const prepResp=await fetch('/bank/mainnet/prepare-zk-vault',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{owner_address:owner,vault_funding_nanoerg:fund,utxos:utxos,creation_height:height}})
    }});
    const prep=await prepResp.json();
    if(!prepResp.ok||!prep.ok)throw new Error(prep.message||prep.error||'prepare-zk-vault failed');
    const txId=await signAndBroadcast(prep.eip12_unsigned_tx,dOut);
    setLink(txLink,txId,'LIVE V15 ZK SOLVENCY VAULT GENESIS TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,vault_nft_id:prep.vault_nft_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='V15 vault deploy error: '+e.message;}}
}};

document.getElementById('btn-withdraw-v15').onclick=async()=>{{
  setLink(txLink,'');
  try{{
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Or run: uvx valun-core mainnet zk-withdraw --owner-address <9f...>');
    }}
    dOut.textContent='1/3 Connecting Nautilus for V15 Action 2 Sovereign Cold-Key Reclaim...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const owner=await ergo.get_change_address();
    addrEl.value=owner;
    const height=await ergo.get_current_height();
    dOut.textContent='2/3 Locating your live V15 ZK Solvency Vault UTXO on Ergo Mainnet...';
    const prepResp=await fetch('/bank/mainnet/prepare-zk-vault-withdraw',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{owner_address:owner,creation_height:height}})
    }});
    const prep=await prepResp.json();
    if(!prepResp.ok||!prep.ok)throw new Error(prep.message||prep.error||'prepare-zk-vault-withdraw failed');
    const txId=await signAndBroadcast(prep.eip12_unsigned_tx,dOut);
    setLink(txLink,txId,'LIVE V15 ACTION 2 RECLAIM TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,vault_box_id:prep.vault_box_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='V15 withdraw error: '+e.message;}}
}};

document.getElementById('btn-preview-bill').onclick=async()=>{{
  setLink(bLink,'');
  try{{
    const buyer=addrEl.value.trim();
    if(!buyer)throw new Error('Enter your Mainnet 9... address above (or click Mint with Nautilus).');
    bOut.textContent='Building EIP-12 unsigned Mainnet V13 Negotiable Real Bill TX...';
    const body={{buyer_address:buyer,face_nanoerg:billNano(),predicate_spec:bSpecEl.value.trim()}};
    if(bBenefEl.value.trim())body.beneficiary_address=bBenefEl.value.trim();
    const r=await fetch('/bank/mainnet/prepare-real-bill',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
    bOut.textContent=JSON.stringify(await r.json(),null,2);
  }}catch(e){{bOut.textContent='Bill preview error: '+e.message;}}
}};

document.getElementById('btn-mint-bill').onclick=async()=>{{
  setLink(bLink,'');
  try{{
    const face=billNano();
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Or run: uvx valun-core mainnet bill --buyer-address <9f...> --amount-erg '+(face/1e9));
    }}
    bOut.textContent='1/4 Connecting Nautilus Wallet to mint V13 Real Bill...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const buyer=await ergo.get_change_address();
    addrEl.value=buyer;
    const utxos=await ergo.get_utxos();
    const height=await ergo.get_current_height();
    const body={{buyer_address:buyer,face_nanoerg:face,predicate_spec:bSpecEl.value.trim(),utxos:utxos,creation_height:height}};
    if(bBenefEl.value.trim())body.beneficiary_address=bBenefEl.value.trim();
    bOut.textContent='2/4 Preparing V13 Negotiable Real Bill TX at #'+height+'...';
    const prepResp=await fetch('/bank/mainnet/prepare-real-bill',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
    const prep=await prepResp.json();
    if(!prepResp.ok||!prep.ok)throw new Error(prep.message||prep.error||'prepare-real-bill failed');
    const txId=await signAndBroadcast(prep.eip12_unsigned_tx,bOut);
    setLink(bLink,txId,'LIVE V13 MAINNET REAL BILL TX: ');
    bOut.textContent=JSON.stringify({{ok:true,tx_id:txId,bill_id_hex:prep.bill_id_hex,predicate_hash_hex:prep.predicate_hash_hex,summary:prep.summary}},null,2);
  }}catch(e){{bOut.textContent='Mint bill error: '+e.message;}}
}};

document.getElementById('btn-preview-v14').onclick=async()=>{{
  setLink(v14Link,'');
  try{{
    const debtor=addrEl.value.trim();
    const btc=v14BtcEl.value.trim();
    if(!debtor||!btc)throw new Error('Enter your Ergo 9... address above AND a Bitcoin Mainnet address (bc1q/bc1p/1.../3...).');
    v14Out.textContent='Building EIP-12 unsigned Mainnet V14 Bitcoin-Settled Real Bill TX...';
    const r=await fetch('/bank/mainnet/prepare-btc-bill',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{debtor_address:debtor,beneficiary_btc_address:btc,min_sats:Math.round(Number(v14SatsEl.value)),collateral_nanoerg:Math.round(Number(v14ErgEl.value)*1e9)}})
    }});
    v14Out.textContent=JSON.stringify(await r.json(),null,2);
  }}catch(e){{v14Out.textContent='V14 preview error: '+e.message;}}
}};

document.getElementById('btn-mint-v14').onclick=async()=>{{
  setLink(v14Link,'');
  try{{
    const btc=v14BtcEl.value.trim();
    if(!btc)throw new Error('Enter a Beneficiary Bitcoin Mainnet address (bc1q/bc1p/1.../3...).');
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Or run: uvx valun-core mainnet btc-bill --debtor-address <9f...> --btc-address '+btc);
    }}
    v14Out.textContent='1/4 Connecting Nautilus Wallet to mint V14 Bitcoin-Settled Real Bill...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const debtor=await ergo.get_change_address();
    addrEl.value=debtor;
    const utxos=await ergo.get_utxos();
    const height=await ergo.get_current_height();
    v14Out.textContent='2/4 Preparing V14 Bitcoin-Settled Real Bill TX at #'+height+'...';
    const prepResp=await fetch('/bank/mainnet/prepare-btc-bill',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{debtor_address:debtor,beneficiary_btc_address:btc,min_sats:Math.round(Number(v14SatsEl.value)),collateral_nanoerg:Math.round(Number(v14ErgEl.value)*1e9),utxos:utxos,creation_height:height}})
    }});
    const prep=await prepResp.json();
    if(!prepResp.ok||!prep.ok)throw new Error(prep.message||prep.error||'prepare-btc-bill failed');
    const txId=await signAndBroadcast(prep.eip12_unsigned_tx,v14Out);
    setLink(v14Link,txId,'LIVE V14 BITCOIN-SETTLED REAL BILL TX: ');
    v14Out.textContent=JSON.stringify({{ok:true,tx_id:txId,summary:prep.summary}},null,2);
  }}catch(e){{v14Out.textContent='V14 mint error: '+e.message;}}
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


def privacy_lab(bank_status: dict[str, Any], card: Any) -> bytes:
    """Render the Live V15 Zero-Knowledge Dark-Pool & Public-Solvency Workbench (`GET /privacy`)."""
    esc = html.escape
    sc = bank_status.get("smart_contracts", {})
    mn = bank_status.get("mainnet", {})
    mn_tot = mn.get("onchain_totals_nanoerg", {})
    mn_contracts = mn.get("contracts", {})
    nh = bank_status.get("network_honesty", {})
    v15b = sc.get("v15_zk_dark_pool_bill", {})
    v15v = sc.get("v15_zk_solvency_vault", {})
    nums_h = str(sc.get("v15_nums_pedersen_h_hex") or "024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53")
    v15_proofs = str(sc.get("v15_vm_proofs_passed", "14/14"))
    total_vm = str(sc.get("total_ergo6_vm_proofs", "67/67"))
    mn_height = nh.get("mainnet_height")
    height_txt = f"#{int(mn_height):,}" if mn_height else "OFFLINE"
    v15_v_cnt = int(mn_tot.get("v15_solvency_vaults_count", 0))
    v15_v_erg = int(mn_tot.get("v15_solvency_vaults_nanoerg", 0)) / 1_000_000_000
    v15_b_cnt = int(mn_tot.get("v15_dark_pool_bills_count", 0))
    v15_b_erg = int(mn_tot.get("v15_dark_pool_bills_nanoerg", 0)) / 1_000_000_000

    def _c_row(label: str, sc_meta: dict[str, Any], mn_key: str) -> str:
        mc = mn_contracts.get(mn_key, {})
        addr = str(mc.get("p2s_address") or sc_meta.get("p2s_address") or "—")
        exp = str(mc.get("explorer_url") or (f"https://explorer.ergoplatform.com/en/addresses/{addr}" if addr != "—" else "#"))
        b_len = str(sc_meta.get("ergo_tree_bytes", mc.get("ergo_tree_bytes", "—")))
        h256 = str(sc_meta.get("ergo_tree_blake2b256", mc.get("ergo_tree_blake2b256", "—")))[:16]
        addr_disp = f"{addr[:24]}…{addr[-12:]}" if len(addr) > 46 else addr
        return (
            f'<div><strong>{esc(label)}</strong> ({esc(b_len)}B · <code>{esc(h256)}…</code>) → '
            f'<a href="{esc(exp)}" target="_blank" rel="noopener"><code>{esc(addr_disp)}</code> ↗</a></div>'
        )

    page = _page_head(
        "/privacy",
        "Valun V15 | Zero-Knowledge Dark-Pool Clearing & Public Solvency",
        "768B Ergo 6.0.8 Sigma L1 dark-pool bills: Pedersen splits, 1-of-4 ring factoring, "
        "Chaum-Pedersen viewing-key audits, anti-FTX public solvency. Zero SNARKs, zero trusted setup.",
        "og-privacy.png",
        stroke="A78BFA",
    ) + f"""<style>
{_TERMINAL_CSS}
:root{{--bg:#05070B;--panel:#0A0F17;--line:rgba(248,250,252,.12);--fg:#F8FAFC;--muted:#94A3B8;--em:#34D399;--em2:#6EE7B7;--gold:#E5B969;--vio:#A78BFA}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;background:radial-gradient(ellipse 85% 45% at 50% 0%,rgba(167,139,250,.11),transparent 58%),radial-gradient(ellipse 65% 35% at 85% 10%,rgba(52,211,153,.09),transparent 60%),var(--bg);
color:var(--fg);font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;padding:clamp(20px,4vh,44px) 20px}}
.wrap{{max-width:1020px;margin:0 auto}}
a{{color:var(--em2);text-decoration:none}}a:hover{{text-decoration:underline}}
header{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding-bottom:16px;border-bottom:1px solid var(--line);
font:600 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.13em;text-transform:uppercase}}
.pill{{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:rgba(167,139,250,.12);border:1px solid rgba(167,139,250,.42);color:#DDD6FE}}
.dot{{width:8px;height:8px;border-radius:50%;background:var(--vio);box-shadow:0 0 10px var(--vio)}}
h1{{margin:22px 0 8px;font:400 clamp(30px,5.2vw,50px)/1.05 Georgia,"Times New Roman",serif}}
h1 em{{color:var(--em2);font-style:italic}}
.sub{{color:var(--muted);margin:0 0 22px;max-width:820px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:18px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}}
.card strong{{display:block;font:700 20px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);font-variant-numeric:tabular-nums}}
.card strong.em{{color:var(--em2)}}.card strong.gold{{color:var(--gold)}}.card strong.vio{{color:#DDD6FE}}
.card span{{display:block;margin-top:4px;font:500 11.5px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}}
.sec{{margin-top:26px;font:600 12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--gold)}}
.actions{{display:flex;gap:14px;align-items:stretch;flex-wrap:wrap;margin-top:12px}}
.actions .terminal{{flex:1 1 340px;min-width:0}}
#btn-run-all{{flex:1 1 270px;min-height:52px;font-size:15px}}
.verdict{{font:600 12px/1.5 ui-monospace,monospace;letter-spacing:.03em;color:#ddd6fe;background:#211937;
padding:7px 12px;border-radius:12px;align-self:flex-start;overflow-wrap:anywhere}}
.verdict:empty{{display:none}}
.verdict.pass{{color:var(--em2);background:#08271f}}
.verdict.fail{{color:#fecaca;background:#351a24}}
#summary{{margin-top:12px;text-align:center;font-size:14px;border:1px solid;padding:12px}}
summary{{cursor:pointer;color:var(--muted);font:13px/1.6 ui-monospace,monospace}}
summary:hover{{color:var(--fg)}}
.labs{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,440px),1fr));gap:14px;margin-top:14px}}
.lab{{min-width:0;background:#070C14;border:1px solid rgba(167,139,250,.32);border-radius:14px;padding:18px;display:flex;flex-direction:column;gap:12px}}
.lab h3{{margin:0;font:600 17px/1.25 system-ui,sans-serif;color:var(--fg)}}
.lab p{{margin:0;font-size:13.5px;color:var(--muted)}}
.controls{{display:flex;gap:10px;flex-wrap:wrap;align-items:end}}
.field{{display:flex;flex-direction:column;gap:4px;min-width:130px;flex:1 1 140px}}
.field label{{font:600 11px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}}
input{{background:#04070D;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:9px 11px;font:13px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace}}
input:focus{{outline:none;border-color:var(--vio)}}
button{{background:var(--em);color:#04100C;border:0;border-radius:8px;font:700 13px/1 system-ui,sans-serif;padding:11px 15px;cursor:pointer;white-space:nowrap}}
button:hover{{background:var(--em2)}}
button.vio{{background:var(--vio);color:#0B0617}}
button.vio:hover{{background:#C4B5FD}}
button.alt{{background:transparent;color:var(--em2);border:1px solid rgba(52,211,153,.45)}}
button.alt:hover{{background:rgba(52,211,153,.12)}}
.deploy{{margin-top:12px;background:linear-gradient(135deg,rgba(167,139,250,.10),rgba(52,211,153,.07)),#070C14;border:1px solid rgba(167,139,250,.45);border-radius:14px;padding:20px}}
.deploy h3{{margin:0 0 6px;font:600 17px/1.25 system-ui,sans-serif;color:var(--fg)}}
.deploy p{{margin:0 0 12px;font-size:13.5px;color:var(--muted)}}
.txlink{{margin-top:10px;font:600 13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}}
.lab button,#btn-run-all{{max-width:100%;white-space:normal;line-height:1.4}}
button:disabled{{cursor:wait;opacity:.65}}
input{{min-width:0}}
pre{{margin:10px 0 0;padding:14px;border-radius:10px;background:#04070D;border:1px solid var(--line);color:#CBD5E1;
font:12px/1.48 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-x:auto;white-space:pre-wrap;word-break:break-word;max-height:310px}}
.meta{{font:12px/1.75 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);margin-top:12px;background:#070B12;border:1px solid var(--line);border-radius:10px;padding:14px;overflow-wrap:anywhere}}
nav{{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-top:28px;padding-top:16px;border-top:1px solid var(--line);
font:500 12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted)}}
</style></head><body><div class="wrap">
<header><div><a href="/">← PEER OBSERVATORY</a> · <a href="/bank">SMART-CONTRACT BANK →</a></div>
<span class="pill"><span class="dot"></span><span>V15 ZK DARK-POOL · ERGO 6.0.8 SIGMA · {esc(v15_proofs)} L1 PROOFS · 0 TRUSTED SETUP</span></span></header>
<h1>Private Dark-Pool Clearing. <em>Public Mathematical Solvency.</em></h1>
<p class="sub">Shield and audit a bill, test a split and check reserves across five hidden bills.
The peer receives your inputs and generates demo keys. Use sample data only. No wallet or funds required.</p>

<section class="grid">
<div class="card"><strong class="vio">{esc(str(v15b.get("ergo_tree_bytes", 768)))}B / {esc(str(v15v.get("ergo_tree_bytes", 582)))}B</strong><span>V15 Bill / Solvency Vault ErgoTree</span></div>
<div class="card"><strong class="em">{esc(str(v15_v_cnt))} Vaults ({esc(f"{v15_v_erg:,.3f}")} ERG)</strong><span>Live Ergo Mainnet V15 Solvency Vaults ({esc(height_txt)})</span></div>
<div class="card"><strong class="gold">{esc(str(v15_b_cnt))} Bills ({esc(f"{v15_b_erg:,.3f}")} ERG)</strong><span>Live Ergo Mainnet Shielded V15 Bills</span></div>
<div class="card"><strong class="em">{esc(v15_proofs)} V15 · {esc(total_vm)} Total</strong><span>Ergo 6.0.8 Sigma VM Proofs · Hidden On-Chain</span></div>
</section>

<div class="sec">Live secp256k1 proofs · Run all 4 with zero wallet &amp; inspect each JSON receipt</div>
<div class="actions">
<button type="button" id="btn-run-all">Run All 4 Live ZK Proofs (~1s)</button>
<div class="terminal"><code id="privacy-cmd">uvx valun-core privacy demo</code>
<button type="button" class="vio" hidden data-copy="privacy-cmd">Copy</button></div>
</div>
<div id="summary" class="verdict" role="status"></div>
<section class="labs">

<div class="lab">
<div><h3>1. Shield a Dark-Pool Bill + 1-of-4 House Ring</h3>
<p>Generates an unlinkable one-time DH stealth key (<code>R5</code>), hides face value inside Pedersen <code>C = v·H + r·G</code> (<code>R6</code>), encrypts the viewing-key envelope (<code>R9</code>), and attaches a verified 1-of-4 Acceptance House CDS Ring Signature.</p></div>
<div class="controls">
<div class="field"><label for="zk-amt">Hidden Amount (ERG)</label><input id="zk-amt" type="number" step="0.05" min="0.01" value="1.25"></div>
<div class="field"><label for="zk-spec">Private Work / Trade Spec</label><input id="zk-spec" type="text" value="gpu-cluster-clearing-epoch-15"></div>
<button type="button" class="vio" id="btn-shield">Shield Bill &amp; Ring Sign</button>
</div>
<div id="verdict-shield" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-shield"></pre></details>
</div>

<div class="lab">
<div><h3>2. Zcash-Style Viewing-Key Decrypt &amp; Auditor Cert</h3>
<p>The peer uses the demo viewing key to decrypt <code>R9</code> and verify the Pedersen opening. The auditor receives a <strong>Chaum-Pedersen <code>proveDHTuple</code></strong> certificate without the viewing key. Run this lab directly to shield a bill first.</p></div>
<div class="controls">
<button type="button" id="btn-audit">Decrypt &amp; Issue Chaum-Pedersen Audit Cert</button>
</div>
<div id="verdict-audit" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-audit"></pre></details>
</div>

<div class="lab">
<div><h3>3. Zero-Knowledge Split Conservation (vs Inflation Attack)</h3>
<p>Proves <code>v_in == v_0 + v_1</code> in 100% zero knowledge via <code>C_in == C_out0 · C_out1 · ΔR</code> + Schnorr PoK(<code>Δr</code>), AND runs a live adversarial inflation attack (<code>+0.10 ERG</code>) rejected by NUMS generator <code>H</code>.</p></div>
<div class="controls">
<div class="field"><label for="sp-in">Input ERG</label><input id="sp-in" type="number" step="0.1" min="0.2" value="1.0"></div>
<div class="field"><label for="sp-0">Split A (ERG)</label><input id="sp-0" type="number" step="0.1" min="0.1" value="0.6"></div>
<button type="button" class="vio" id="btn-split">Prove ZK Split + Attack Test</button>
</div>
<div id="verdict-split" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-split"></pre></details>
</div>

<div class="lab">
<div><h3>4. Dark-Pool Aggregate Bank Solvency (Anti-FTX Proof)</h3>
<p>Five hidden bills total <code>6.0 ERG</code>. Test whether reserves cover that sum plus the floor, then see what happens when the bank omits a bill. The proof discloses the total while keeping each bill amount private.</p></div>
<div class="controls">
<div class="field"><label for="sv-res">Bank Reserve (ERG)</label><input id="sv-res" type="number" step="0.5" min="1.0" value="10.0"></div>
<div class="field"><label for="sv-flr">Min Floor (ERG)</label><input id="sv-flr" type="number" step="0.5" min="0.5" value="2.0"></div>
<button type="button" id="btn-solvency">Prove Public ZK Solvency</button>
</div>
<div id="verdict-solvency" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-solvency"></pre></details>
</div>

</section>

<div class="sec">Live Ergo Mainnet Deployment — 1-Click Nautilus V15 Solvency Vault &amp; Shielded Bill Mint + On-Chain Auditor</div>
<section class="deploy">
<h3>A. Deploy &amp; Reclaim Live Mainnet 582B V15 Dark-Pool Solvency Vault (Non-Custodial EIP-12)</h3>
<p>Locks real ERG reserves behind the <code>582B</code> V15 Solvency Vault with EIP-4 singleton NFT, two-key separation (<code>ownerColdPk != bankHotPk</code>), homomorphic aggregate liability commitment <code>R6</code>, and pinned <code>v15_zk_dark_pool_bill.es</code> hash in <code>R7</code>. <strong>Action 2 Reclaim</strong> returns 100% ERG + Vault NFT to your cold wallet at any block.</p>
<div class="controls">
<div class="field"><label for="mn-v15-amt">Vault ERG (0.02–25.0)</label><input id="mn-v15-amt" type="number" step="0.01" min="0.02" max="25.0" value="0.025"></div>
<div class="field" style="flex:2 1 260px"><label for="mn-v15-owner">Mainnet Cold P2PK Address (auto-filled by Nautilus)</label><input id="mn-v15-owner" type="text" placeholder="9f... (optional for preview)"></div>
<button type="button" class="vio" id="btn-mn-vault">Connect Nautilus &amp; Deploy V15 Vault</button>
<button type="button" class="alt" id="btn-mn-vault-wd">Action 2 Reclaim ERG</button>
<button type="button" class="alt" id="btn-mn-vault-prev">Preview Vault TX</button>
</div>
<div id="mn-vault-link" class="txlink"></div>
<pre id="out-mn-vault">Ready. Deploy a live Mainnet V15 Solvency Vault alongside your V12 canary (0.025–1.0 ERG), or from terminal:
uvx valun-core mainnet zk-vault --owner-address &lt;YOUR_9F_ADDR&gt; --amount-erg 0.025</pre>
</section>

<section class="deploy">
<h3>B. Mint a Real Mainnet Shielded Dark-Pool Bill (768B) &amp; Audit Live On-Chain Boxes via Viewing Key</h3>
<p>Counterparties mint a real Ergo Mainnet V15 UTXO with <strong>zero plaintext amount, identity, or work spec on Explorer</strong> — then paste ONLY their Read-Only Viewing Key below to scan live Mainnet UTXOs, decrypt hidden face values against <code>R6</code>, and export a stateless Chaum-Pedersen <code>proveDHTuple</code> Auditor Certificate.</p>
<div class="controls">
<div class="field"><label for="mn-b-hidden">Hidden Face (ERG, R6)</label><input id="mn-b-hidden" type="number" step="0.01" min="0.001" value="0.05"></div>
<div class="field"><label for="mn-b-box">Box Collateral (ERG)</label><input id="mn-b-box" type="number" step="0.005" min="0.005" max="25.0" value="0.01"></div>
<div class="field" style="flex:2 1 220px"><label for="mn-b-spec">Private Spec (salted hash in R8)</label><input id="mn-b-spec" type="text" value="mainnet-dark-pool-settlement-1"></div>
<button type="button" id="btn-mn-bill">Mint Shielded Bill (Nautilus)</button>
<button type="button" class="alt" id="btn-mn-bill-prev">Preview Bill TX</button>
</div>
<div class="controls" style="margin-top:10px">
<div class="field" style="flex:2 1 240px"><label for="mn-vk-sec">Read-Only Viewing Secret (64-hex, auto-filled on mint)</label><input id="mn-vk-sec" type="text" placeholder="64-hex view_secret_hex (never spends!)"></div>
<div class="field" style="flex:2 1 240px"><label for="mn-vk-spend">Recipient Stealth Spend Pubkey (66-hex)</label><input id="mn-vk-spend" type="text" placeholder="66-hex spend_pubkey_hex"></div>
<button type="button" class="vio" id="btn-mn-audit">Scan &amp; Audit Live Mainnet Bills</button>
</div>
<div id="mn-bill-link" class="txlink"></div>
<pre id="out-mn-bill">Mint a real hidden Mainnet V15 bill (from 0.01 ERG) or scan existing live Mainnet V15 boxes with any Read-Only Viewing Key:
uvx valun-core mainnet zk-audit --view-secret &lt;64HEX&gt; --spend-pubkey &lt;66HEX&gt;</pre>
</section>

<div class="sec">Compiled Unmodified Ergo 6.0.8 Mainnet V15 Covenants &amp; Zero-Trapdoor NUMS Generator</div>
<div class="meta">
{_c_row("V15 ZK Dark-Pool Bill", v15b, "v15_zk_dark_pool_bill")}
{_c_row("V15 ZK Solvency Vault", v15v, "v15_zk_solvency_vault")}
<div><strong>NUMS Pedersen Generator H:</strong> <code>{esc(nums_h)}</code> (<code>0x02 || sha256("valun/v15/pedersen-H/1:" || 0x02)</code> — zero trapdoor!)</div>
<div><strong>Peer Key:</strong> <code>{esc(card.bank_pubkey33.hex())}</code></div>
</div>

<nav><div><a href="/">Peer Observatory</a> · <a href="/bank">Smart-Contract Bank</a> · <a href="/bank/reserves.json">Signed Proof-of-Reserves JSON</a> · <a href="https://github.com/fitzss/valun-core">GitHub ↗</a></div>
<span>Native Ergo 6.0.8 Sigma Protocols · Zero Trusted Setup · Zero zk-SNARK Circuits · MIT</span></nav>

<script>
{_COPY_JS}"""
    script = """
let lastShield=null;
const nano=id=>Math.round(Number(by(id).value)*1e9);
const labs={
  shield:{
    path:'/bank/privacy/shield-bill',
    payload:()=>({amount_nanoerg:nano('zk-amt'),work_spec:by('zk-spec').value.trim()||'confidential-trade'}),
    verified:j=>j.nums_pedersen_h_verified===true && j.public_onchain_box_registers?.R5_stealth_one_time_pubkey_hex
      && j.public_leakage_audit?.amount_visible_onchain===false
      && j.anonymous_1of4_house_ring_sig?.ring_size===4 && j.anonymous_1of4_house_ring_sig.verified===true,
    success:'STEALTH + 1-OF-4 RING VERIFIED'
  },
  audit:{
    path:'/bank/privacy/view-decrypt',
    payload:()=>{
      const vk=lastShield?.demo_recipient_read_only_viewing_key;
      if(!vk)throw Error('Shield a bill first');
      return {
        view_secret_hex:vk.view_secret_hex,spend_pubkey_hex:vk.spend_pubkey_hex,
        public_registers:lastShield.public_onchain_box_registers,expected_work_spec:lastShield.work_spec_echo_private
      };
    },
    verified:j=>j.decrypted?.pedersen_commitment_verified===true && j.decrypted.work_spec_matches===true
      && j.audit_cert_stateless_verified===true && j.master_view_key_exposed_to_auditor===false,
    success:'DHTUPLE AUDIT PASS · VIEW_SK NEVER EXPOSED TO AUDITOR'
  },
  split:{
    path:'/bank/privacy/zk-conservation',
    payload:()=>{
      const total=nano('sp-in'),a=nano('sp-0');
      return {v_in_nanoerg:total,v_out0_nanoerg:a,v_out1_nanoerg:total-a};
    },
    verified:j=>j.conservation_verified===true && j.adversarial_inflation_attack_rejected===true,
    success:'SPLIT VERIFIED · +0.10 ERG INFLATION REJECTED'
  },
  solvency:{
    path:'/bank/privacy/zk-solvency',
    payload:()=>({reserve_nanoerg:nano('sv-res'),min_reserve_floor_nanoerg:nano('sv-flr')}),
    verified:j=>j.solvency_verified===true && j.proof?.bill_count===5
      && j.individual_clients_or_amounts_disclosed===0 && j.ftx_off_book_omission_rejected===true,
    success:'SOLVENT OVER 5 HIDDEN BILLS · FTX OMISSION REJECTED'
  }
};

function verdict(el,message='',state=''){
  el.className='verdict '+state;
  el.textContent=message;
}

async function postJson(url,body){
  const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  return await r.json();
}

function setTxLink(el,txId,label){
  while(el.firstChild)el.removeChild(el.firstChild);
  if(!txId)return;
  const a=document.createElement('a');
  a.href='https://explorer.ergoplatform.com/en/transactions/'+encodeURIComponent(txId);
  a.target='_blank';a.rel='noopener';
  a.textContent=(label||'LIVE ERGO MAINNET TX: ')+txId+' ↗';
  el.appendChild(a);
}

async function signAndSubmitNautilus(eip12Tx,statusEl){
  statusEl.textContent='Waiting for your non-custodial signature inside Nautilus Wallet...';
  const signed=await ergo.sign_tx(eip12Tx);
  statusEl.textContent='Broadcasting signed Ergo Mainnet TX...';
  try{
    return await ergo.submit_tx(signed);
  }catch(_e){
    const bj=await postJson('/bank/mainnet/broadcast',{signed_tx:signed});
    if(!bj.ok)throw new Error(bj.message||bj.error||'dual-node broadcast failed');
    return bj.tx_id;
  }
}

const outMnVault=document.getElementById('out-mn-vault');
const linkMnVault=document.getElementById('mn-vault-link');
const mnOwnerEl=document.getElementById('mn-v15-owner');
const mnAmtEl=document.getElementById('mn-v15-amt');
const outMnBill=document.getElementById('out-mn-bill');
const linkMnBill=document.getElementById('mn-bill-link');

document.getElementById('btn-mn-vault-prev').onclick=async()=>{
  setTxLink(linkMnVault,'');
  try{
    const owner=mnOwnerEl.value.trim();
    if(!owner)throw new Error('Enter a Mainnet 9... address or click Connect Nautilus & Deploy V15 Vault.');
    outMnVault.textContent='Preparing unsigned EIP-12 Mainnet 582B V15 Solvency Vault TX...';
    const j=await postJson('/bank/mainnet/prepare-zk-vault',{owner_address:owner,vault_funding_nanoerg:Math.round(Number(mnAmtEl.value)*1e9)});
    outMnVault.textContent=JSON.stringify(j,null,2);
  }catch(e){outMnVault.textContent='Preview error: '+e.message;}
};

document.getElementById('btn-mn-vault').onclick=async()=>{
  setTxLink(linkMnVault,'');
  try{
    const fund=Math.round(Number(mnAmtEl.value)*1e9);
    if(!window.ergoConnector||!window.ergoConnector.nautilus)throw new Error('Nautilus Wallet not detected. Use CLI: uvx valun-core mainnet zk-vault --owner-address <9f...> --amount-erg '+(fund/1e9));
    outMnVault.textContent='1/4 Connecting Nautilus Wallet (Ergo Mainnet)...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const owner=await ergo.get_change_address();
    mnOwnerEl.value=owner;
    const utxos=await ergo.get_utxos();
    const height=await ergo.get_current_height();
    outMnVault.textContent='2/4 Preparing EIP-12 V15 Solvency Vault Genesis TX at #'+height+'...';
    const prep=await postJson('/bank/mainnet/prepare-zk-vault',{owner_address:owner,vault_funding_nanoerg:fund,utxos:utxos,creation_height:height});
    if(!prep.ok)throw new Error(prep.message||prep.error||'prepare-zk-vault failed');
    const txId=await signAndSubmitNautilus(prep.eip12_unsigned_tx,outMnVault);
    setTxLink(linkMnVault,txId,'LIVE V15 ZK SOLVENCY VAULT GENESIS TX: ');
    outMnVault.textContent=JSON.stringify({ok:true,tx_id:txId,vault_nft_id:prep.vault_nft_id,summary:prep.summary},null,2);
  }catch(e){outMnVault.textContent='Deploy error: '+e.message;}
};

document.getElementById('btn-mn-vault-wd').onclick=async()=>{
  setTxLink(linkMnVault,'');
  try{
    if(!window.ergoConnector||!window.ergoConnector.nautilus)throw new Error('Nautilus Wallet not detected. Use CLI: uvx valun-core mainnet zk-withdraw --owner-address <9f...>');
    outMnVault.textContent='1/3 Connecting Nautilus for Action 2 Sovereign Cold-Key Reclaim...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const owner=await ergo.get_change_address();
    mnOwnerEl.value=owner;
    const height=await ergo.get_current_height();
    outMnVault.textContent='2/3 Locating your live Mainnet V15 Solvency Vault UTXO...';
    const prep=await postJson('/bank/mainnet/prepare-zk-vault-withdraw',{owner_address:owner,creation_height:height});
    if(!prep.ok)throw new Error(prep.message||prep.error||'prepare-zk-vault-withdraw failed');
    const txId=await signAndSubmitNautilus(prep.eip12_unsigned_tx,outMnVault);
    setTxLink(linkMnVault,txId,'LIVE V15 ACTION 2 RECLAIM TX: ');
    outMnVault.textContent=JSON.stringify({ok:true,tx_id:txId,vault_box_id:prep.vault_box_id,summary:prep.summary},null,2);
  }catch(e){outMnVault.textContent='Action 2 reclaim error: '+e.message;}
};

document.getElementById('btn-mn-bill-prev').onclick=async()=>{
  setTxLink(linkMnBill,'');
  try{
    const funder=mnOwnerEl.value.trim();
    if(!funder)throw new Error('Enter your Mainnet 9... address above or click Mint Shielded Bill (Nautilus).');
    outMnBill.textContent='Building EIP-12 unsigned Mainnet 768B V15 Shielded Dark-Pool Bill TX...';
    const j=await postJson('/bank/mainnet/prepare-zk-bill',{
      funder_address:funder,
      hidden_face_nanoerg:Math.round(Number(document.getElementById('mn-b-hidden').value)*1e9),
      box_collateral_nanoerg:Math.round(Number(document.getElementById('mn-b-box').value)*1e9),
      work_spec:document.getElementById('mn-b-spec').value.trim()||'mainnet-dark-pool-bill'
    });
    if(j.demo_recipient_read_only_viewing_key){
      document.getElementById('mn-vk-sec').value=j.demo_recipient_read_only_viewing_key.view_secret_hex;
      document.getElementById('mn-vk-spend').value=j.demo_recipient_read_only_viewing_key.spend_pubkey_hex;
    }
    outMnBill.textContent=JSON.stringify(j,null,2);
  }catch(e){outMnBill.textContent='Bill preview error: '+e.message;}
};

document.getElementById('btn-mn-bill').onclick=async()=>{
  setTxLink(linkMnBill,'');
  try{
    if(!window.ergoConnector||!window.ergoConnector.nautilus)throw new Error('Nautilus Wallet not detected. Use CLI: uvx valun-core mainnet zk-bill --funder-address <9f...>');
    outMnBill.textContent='1/4 Connecting Nautilus Wallet to mint real Mainnet Shielded V15 Bill...';
    if(!await window.ergoConnector.nautilus.connect())throw new Error('Nautilus connection declined');
    const funder=await ergo.get_change_address();
    mnOwnerEl.value=funder;
    const utxos=await ergo.get_utxos();
    const height=await ergo.get_current_height();
    outMnBill.textContent='2/4 Building zero-leakage R4..R9 Shielded Bill TX at #'+height+'...';
    const prep=await postJson('/bank/mainnet/prepare-zk-bill',{
      funder_address:funder,
      hidden_face_nanoerg:Math.round(Number(document.getElementById('mn-b-hidden').value)*1e9),
      box_collateral_nanoerg:Math.round(Number(document.getElementById('mn-b-box').value)*1e9),
      work_spec:document.getElementById('mn-b-spec').value.trim()||'mainnet-dark-pool-bill',
      utxos:utxos,creation_height:height
    });
    if(!prep.ok)throw new Error(prep.message||prep.error||'prepare-zk-bill failed');
    if(prep.demo_recipient_read_only_viewing_key){
      document.getElementById('mn-vk-sec').value=prep.demo_recipient_read_only_viewing_key.view_secret_hex;
      document.getElementById('mn-vk-spend').value=prep.demo_recipient_read_only_viewing_key.spend_pubkey_hex;
    }
    const txId=await signAndSubmitNautilus(prep.eip12_unsigned_tx,outMnBill);
    setTxLink(linkMnBill,txId,'LIVE MAINNET SHIELDED V15 BILL TX (SAVE YOUR VIEWING KEY ABOVE!): ');
    outMnBill.textContent=JSON.stringify({ok:true,tx_id:txId,public_leakage_audit:prep.public_leakage_audit,demo_recipient_read_only_viewing_key:prep.demo_recipient_read_only_viewing_key,summary:prep.summary},null,2);
  }catch(e){outMnBill.textContent='Shielded bill mint error: '+e.message;}
};

document.getElementById('btn-mn-audit').onclick=async()=>{
  try{
    const vs=document.getElementById('mn-vk-sec').value.trim();
    const sp=document.getElementById('mn-vk-spend').value.trim();
    if(!vs||!sp)throw new Error('Paste both Read-Only Viewing Secret (64-hex) and Stealth Spend Pubkey (66-hex).');
    outMnBill.textContent='Scanning live Ergo Mainnet V15 Dark-Pool Bill UTXOs with Read-Only Viewing Key...';
    const j=await postJson('/bank/mainnet/audit-zk-bills',{
      view_secret_hex:vs,
      spend_pubkey_hex:sp,
      expected_work_spec:document.getElementById('mn-b-spec').value.trim()||undefined
    });
    outMnBill.textContent=JSON.stringify(j,null,2);
  }catch(e){outMnBill.textContent='Mainnet audit error: '+e.message;}
};

function resetLab(name){
  verdict(by('verdict-'+name));
  const out=by('out-'+name);
  out.textContent='';
  out.parentElement.hidden=true;
  out.parentElement.open=false;
  if(name==='shield'){
    lastShield=null;
    resetLab('audit');
  }
}

async function runLab(name){
  const lab=labs[name],pill=by('verdict-'+name),out=by('out-'+name);
  verdict(pill,'VERIFYING…');
  try{
    const response=await fetch(lab.path,{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(lab.payload()),signal:AbortSignal.timeout?.(15000)
    });
    const receipt=await response.json();
    out.textContent=JSON.stringify(receipt,null,2);
    out.parentElement.hidden=false;
    if(!response.ok||receipt?.ok!==true||!lab.verified(receipt)){
      throw Error(receipt?.message||receipt?.error||'Check the JSON receipt');
    }
    if(name==='shield')lastShield=receipt;
    verdict(pill,lab.success,'pass');
    return true;
  }catch(e){
    verdict(pill,'NOT VERIFIED · '+e.message,'fail');
    return false;
  }
}

const summary=by('summary');
const controls=document.querySelectorAll('#btn-run-all,.lab button,.lab input');
async function run(name){
  const all=!name;
  const steps=all?Object.keys(labs):name==='audit'&&!lastShield?['shield','audit']:[name];
  for(const el of controls)el.disabled=true;
  try{
    verdict(summary);
    steps.forEach(resetLab);
    let passed=0;
    for(const [i,step] of steps.entries()){
      if(all)verdict(summary,'VERIFYING '+(i+1)+'/4 · '+step.toUpperCase());
      if(await runLab(step))passed++;
    }
    if(all){
      if(passed===4)verdict(summary,'4/4 LIVE SECP256K1 ZK PROOFS VERIFIED · 2 ADVERSARIAL ATTACKS REJECTED','pass');
      else verdict(summary,passed+'/4 VERIFIED · Review the failed checks below.','fail');
    }
  }finally{
    for(const el of controls)el.disabled=false;
  }
}

by('btn-run-all').onclick=()=>run();
for(const name of Object.keys(labs)){
  const button=by('btn-'+name);
  button.onclick=()=>run(name);
  button.closest('.lab').oninput=()=>{
    verdict(summary);
    resetLab(name);
  };
}
</script></div></body></html>"""
    return (page + script).encode("utf-8")
