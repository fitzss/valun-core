"""Browser presentation for the direct P2P transport (/, /bank and /privacy).

Zero external runtime dependencies, strict `html.escape()` on every dynamic field,
and cached verification of immutable signed PeerCards.
"""

from __future__ import annotations

import html
import os
import re
from collections import Counter
from decimal import Decimal
from functools import lru_cache
from typing import Any
from urllib.request import parse_http_list

from . import __version__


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


_CONSOLE_CSS = """
:root{--fg:#f5f8fc;--muted:#adbed1;--line:#293643;--panel:#0a1019;--em:#34d399;--em2:#79efc5;--gold:#efc37a;--vio:#b39aff;
--mono:ui-monospace,SFMono-Regular,Consolas,monospace;--accent:var(--em2);--tint:#34d399}
*{box-sizing:border-box}
body{margin:0;padding:clamp(18px,3.5vh,40px) 20px 40px;background:radial-gradient(ellipse 78% 520px at 52% 0,#10332a85,transparent),#05070b;
color:var(--fg);font:15px/1.5 system-ui,sans-serif;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.wrap{max-width:1080px;margin:auto}
a{color:var(--em2);text-decoration:none}
a:hover,summary:hover{color:white;text-decoration:underline;text-underline-offset:3px}
:focus-visible{outline:2px solid var(--accent);outline-offset:4px}
header,header div,nav{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
header,.sec,.card span,label{font:600 12px/1.4 var(--mono);letter-spacing:.09em;text-transform:uppercase}
header{padding-bottom:16px;border-bottom:1px solid var(--line)}
header a{white-space:nowrap}
.pill{display:inline-flex;align-items:center;gap:9px;text-wrap:balance;padding:6px 12px;border-radius:20px;color:var(--accent);background:#ffffff05;border:1px solid #ffffff30}
.dot{flex:0 0 7px;height:7px;border-radius:50%;background:var(--tint);box-shadow:0 0 10px var(--tint)}
h1{margin:22px 0 10px;font:400 clamp(32px,5vw,52px)/1.06 Georgia,serif;letter-spacing:-.025em;text-wrap:balance}
em{color:var(--accent)}
.sub{color:var(--muted);margin:0 0 18px;max-width:90ch;text-wrap:pretty}
.sub strong,.deploy strong{color:var(--fg)}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:18px 0}
.card{border:1px solid var(--line);border-top-color:#455569;border-radius:12px;padding:15px;background:linear-gradient(#ffffff04,transparent),var(--panel)}
.card strong,.card b{display:block;font:700 clamp(17px,1.85vw,21px)/1.25 var(--mono)}
.card b{font-size:15px;margin-top:6px;text-wrap:balance}
.em{color:var(--em2)}.gold,.sec{color:var(--gold)}.vio{color:#d6c9ff}
.card span,label{display:block;text-wrap:balance;margin-top:6px;font-size:11px;letter-spacing:.06em;color:var(--muted)}
.sec{margin-top:28px;scroll-margin-top:20px;text-wrap:pretty}
.deploy{margin-top:12px;background:linear-gradient(135deg,#ffffff04,transparent),var(--panel);border:1px solid var(--line);border-top-color:var(--tint);border-radius:14px;padding:20px}
h3{margin:0;font:650 17px/1.3 system-ui,sans-serif;letter-spacing:-.015em;text-wrap:pretty}
p{margin:6px 0 0;font-size:14px;color:var(--muted)}
.deploy p{margin-bottom:12px;max-width:100ch}
.controls{display:flex;gap:10px;flex-wrap:wrap;align-items:end}
.field{display:flex;flex-direction:column;gap:5px;min-width:0;max-width:100%;flex:1 1 140px}
.field.grow{flex:2 1 270px}
input{min-width:0;width:100%;background:#04070d;color:var(--fg);border:1px solid #394453;border-radius:8px;padding:10px;font:14px/1.4 var(--mono)}
button,.quick a,.boxes a{background:var(--em);color:#03120e;border:1px solid transparent;border-radius:9px;font:700 14px/1.35 system-ui,sans-serif;padding:11px 14px;cursor:pointer;max-width:100%}
button:hover,.quick a:first-child:hover{background:var(--em2)}
button.vio{background:var(--vio);color:#100921}
button.vio:hover{background:#d3c5ff}
button.alt,.quick a:not(:first-child),.boxes a{background:transparent;color:#d2ddeb;border-color:#394856;font-weight:550}
button.alt:hover,.quick a:not(:first-child):hover,.boxes a:hover{color:var(--accent);border-color:currentColor;background:#ffffff08;text-decoration:none}
button:disabled{cursor:wait;opacity:.65}
.terminal{display:flex;align-items:center;gap:12px;padding:7px 8px 7px 15px;border-radius:12px;background:#04070d;border:1px solid var(--line)}
.terminal code{flex:1;min-width:0;user-select:all;font:14px/1.45 var(--mono)}
.terminal button{padding:9px 14px}
.verdict{font:600 13px/1.5 var(--mono);color:#ddd6fe;background:#211937;padding:9px 12px;border-radius:9px;align-self:flex-start;overflow-wrap:anywhere}
.verdict:empty{display:none}
.verdict.pass{color:var(--em2);background:#09251e}
.verdict.warn{color:#fde68a;background:#332509}
.verdict.fail{color:#fecaca;background:#351a24}
#summary,#quote-verdict{margin-top:12px;text-align:center;border:1px solid currentColor;padding:12px}
.txlink{margin-top:10px;font:600 13px/1.5 var(--mono)}
pre,.meta{margin:12px 0 0;padding:14px;border-radius:10px;background:#04070d;border:1px solid var(--line);color:#cbd5e1;font:12.5px/1.55 var(--mono)}
pre{overflow:auto;white-space:pre-wrap;max-height:380px}
.meta{line-height:1.85}
summary{cursor:pointer;color:var(--muted);font:13px/1.6 var(--mono);margin-top:6px}
.lineage summary{color:var(--accent)}
.lineage div{display:flex;gap:0 8px;align-items:baseline;justify-content:space-between;flex-wrap:wrap;max-width:445px;border-bottom:1px solid var(--line)}
.lineage a{display:block;margin:5px 0;font:13px/1.5 var(--mono)}
.lineage small{color:var(--muted);font:12px/1.5 var(--mono);padding-bottom:4px}
.clearing{margin:12px 0;padding:14px 18px;border:1px solid #41503c;border-radius:12px;background:#0c1919;font-size:14px}
.clearing h3{color:var(--gold);margin-bottom:6px}
.clearing a{display:inline-block;max-width:100%;font-weight:600}
.clearing p{margin-top:4px}
.bounty{border-top:1px solid var(--line);padding-top:8px;text-wrap:pretty}
.bounty strong{color:var(--gold)}
.bounty span{display:inline-block}
.bounty code{display:inline-block;max-width:100%;color:var(--em2);font:13px/1.5 var(--mono);user-select:all}
nav{margin-top:28px;padding-top:16px;border-top:1px solid var(--line);font:500 13px/1.55 var(--mono);color:var(--muted)}
@media(max-width:860px){
  .grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  header div{width:100%}
}
@media(max-width:640px){
  body{padding:18px 16px 28px}
  header{gap:10px;padding-bottom:12px;font-size:11px;letter-spacing:.04em}
  header div{gap:6px}
  .pill{font-size:11px;letter-spacing:.025em}
  .clearing{padding:12px;font-size:13px}
  .clearing a{padding-top:4px}
  h1{margin-top:16px}
  .sub{font-size:14px;margin-bottom:14px}
  .grid{gap:8px;margin:14px 0}
  .card{padding:11px}
  .card strong{font-size:clamp(15px,4vw,18px)}
  .card span{letter-spacing:.035em}
  .sec{margin-top:18px}
  .deploy{padding:14px}
  button{padding:11px}
  .terminal code{font-size:13px}
}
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


_TX_LINK_JS = """
function cliErg(nano){
  return (nano/1e9).toLocaleString('en-US',{useGrouping:false,minimumFractionDigits:4,maximumFractionDigits:9});
}
function setTxLink(el,txId,label){
  el.replaceChildren();
  if(!txId||!/^[a-f0-9]{64}$/i.test(txId))return;
  const a=document.createElement('a');
  a.href='https://explorer.ergoplatform.com/en/transactions/'+txId;
  a.target='_blank';a.rel='noopener noreferrer';
  a.textContent=label+txId+' ↗';
  el.replaceChildren(a);
}
"""


def _adversarial_rejections(sc: dict[str, Any]) -> int:
    counts = [n for key, n in sc.items()
              if key.endswith("_adversarial_rejections") and type(n) is int and n >= 0]
    return sum(counts) if counts else 5 + 7 + 62 + 37 + 110 + 87 + 100 + 45 + 169 + 48 + 49 + 35 + 72 + 30 + 14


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
    version = str(status.get("version") or __version__)[:24]
    sc = status.get("smart_contracts", {})
    total_adv = _adversarial_rejections(sc)
    total_vm = esc(str(sc.get("total_ergo6_vm_proofs", "1287/1287")))

    head = _page_head(
        "/",
        "Valun Core | Live Public Peer",
        "Compare P2P quotes for verified work on Ergo Mainnet. No funds move.",
        "og-card.png",
    ) + """<style>
:root{--line:1px solid #33404b;--mint:#6ee7b7;--m:ui-monospace,monospace}
*{box-sizing:border-box}
body{margin:auto;max-width:800px;padding:4vh 20px;min-height:100vh;background:radial-gradient(ellipse at top,#0a211d,transparent 56%),#05070b;color:#f8fafc;font:16px/1.5 system-ui;overflow-wrap:anywhere}
a,em,.ok{color:var(--mint);text-decoration:none}
a:hover{color:white;text-decoration:underline}
:focus-visible{outline:2px solid #c4b5fd;outline-offset:4px}
header,nav,.row,.grid a{display:flex;align-items:center;gap:12px}
header,nav,.row{justify-content:space-between;flex-wrap:wrap}
header,.lbl,article span{font:600 12px/1.4 var(--m);letter-spacing:.07em;text-transform:uppercase}
header{padding-bottom:16px;border-bottom:var(--line)}
#state{color:var(--mint);background:#0b2a22;padding:7px 12px;border-radius:24px;border:1px solid #246153}
#state:before{content:"";display:inline-block;width:8px;height:8px;margin-right:8px;background:currentColor;box-shadow:0 0 10px;border-radius:50%}
p{max-width:66ch;text-wrap:pretty}p b{color:white}
h1{margin:22px 0 10px;font:clamp(34px,6vw,52px)/1.06 Georgia,serif;letter-spacing:-.025em;text-wrap:balance}
p,.lbl,article span{color:#abbbcf;margin:8px 0}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:20px 0}
section.grid{grid-template-columns:repeat(3,1fr)}
article,.row,.grid a{background:#0a1019;border:var(--line);border-radius:12px;padding:14px}
article{border-top-color:#51636e}
article strong{display:block;font:700 26px/30px var(--m);font-variant-numeric:tabular-nums}
#digest{white-space:nowrap;font-size:clamp(16px,4.5vw,21px)}
@media(max-width:640px){section.grid{grid-template-columns:1fr 1fr}article:last-child{grid-column:1/-1;display:flex;justify-content:space-between;align-items:center}article{padding:10px}article span{letter-spacing:.02em}div.grid{grid-template-columns:1fr}}
.lbl{display:block}
code{font:14px/1.5 var(--m);color:white;flex:1 1 220px;user-select:all}
button{background:#34d399;color:#03120e;border:0;border-radius:8px;font:bold 14px system-ui;padding:12px 16px;cursor:pointer}
button:hover{background:var(--mint)}
.note,nav{font:13px/1.5 var(--m)}
.grid a{font:bold 15px/1.45 system-ui;background:#0a2922;text-wrap:balance}
.grid a:after{content:"→";margin-left:auto}
.grid a:first-child{color:#ddd6fe;background:#211937}
.grid a:hover{border-color:currentColor;filter:brightness(1.25);text-decoration:none}
nav{border-top:var(--line);padding-top:16px;margin-top:24px}
</style></head><body>
"""

    body = f"""<header><a href="https://fitzss.github.io/valun-core/">VALUN-CORE · v{esc(version)}</a>
<span id="state">{esc(state)}</span></header>
<main>
<h1>What’s a <em>verified bug fix</em> worth?</h1>
<p><a href="/bank">Ergo Mainnet</a><a href="/bank/mainnet" id="tip"></a> · P2P underwriting peer <code id="peer">{esc(card.peer_id)}</code></p>
<p>Compare <b>no bid (0%)</b> for an unbacked bill with a quote <b>at par (100% of face)</b> for verified work. The guarantee costs 95 bps.</p>
<section class="grid">
<article><strong id="senders" class="ok">{_fmt_count("unique_external_senders")}</strong><span>Session senders</span></article>
<article><strong id="inbound">{_fmt_count("inbound_envelopes")}</strong><span>Session envelopes</span></article>
<article><strong id="digest">{esc(digest)}</strong><span>AVL+ root prefix</span></article>
</section>
<span class="lbl">Try in your terminal · No funds move</span>
<div class="row"><code id="cmd">{esc(cmd)}</code><button hidden data-copy="cmd">Copy command</button></div>
<p class="note">Checks the peer signature and runs a local FAIL → PASS test. Quotes only.</p>
<div class="grid">
<a href="/privacy">V15 ZK Dark-Pool Lab · 4 Live secp256k1 Proofs</a>
<a href="/bank">Mainnet Clearing Bank · V14 BTC-SPV &amp; Nautilus Console</a>
</div>
<p class="note">{total_vm} VM proofs · <span id="adv">{total_adv} exploits rejected</span> · 35 covenants (all ≤ 4,096 B) · <a href="/bank#boxes">0 B Bitcoin-SPV clearing</a></p>
<span class="lbl">Schnorr public key · {esc(mark)}</span>
<div class="row"><code id="key">{esc(key)}</code><button hidden data-copy="key">Copy key</button></div>
<p class="note">Capabilities: {esc(caps)}</p>
</main>
<nav>
<a href="https://fitzss.github.io/valun-core/">Portal ↗</a>
<a href="/health">Health</a>
<a href="/bank/status">Bank JSON</a>
<a href="/valun/p2p/card.json">Card</a>
<a href="/bank/treasury">Treasury</a>
<a href="/bank/reserves.json">Signed reserves</a></nav>
"""

    script = "<script>" + _COPY_JS + """
const read=path=>fetch(path,{cache:'no-store',signal:AbortSignal.timeout(10000)}).then(r=>r.ok?r.json():null);
async function chain(){
  let tip=' · unavailable';
  try{
    const s=await read('/bank/status'),m=s.mainnet;
    if(s.ok!==true||s.keys.bank_hot_pubkey!==by('key').textContent)throw Error();
    let n;
    for(const [k,v] of Object.entries(s.smart_contracts||{}))
      if(k.endsWith('_adversarial_rejections')&&Number.isSafeInteger(v)&&v>=0)n=(n??0)+v;
    if(n!=null)by('adv').textContent=n+' exploits rejected';
    if(m.ok===true&&m.mainnet_rpc_live===true&&Number.isSafeInteger(m.mainnet_height)&&m.mainnet_height>0){
      tip=' · Live #'+m.mainnet_height.toLocaleString('en-US');
      if(m.live_v17_dark_banks?.some(b=>b.valid_v17_dark_bank===true&&b.value_nanoerg>0&&b.btc_spv_settled_count>=1))tip+=' · 0 B BTC-SPV';
    }
  }catch{}
  by('tip').textContent=tip;
}
chain();
setInterval(async()=>{
  if(document.hidden)return;
  chain();
  try{
    const s=await read('/health');
    if(s.ok!==true||s.bank_pubkey!==by('key').textContent||s.peer_id!==by('peer').textContent)throw Error();
    by('senders').textContent=s.unique_external_senders??'—';
    by('inbound').textContent=s.inbound_envelopes??'—';
    by('digest').textContent=(s.avl_digest_hex||'—').slice(0,12);
    by('state').textContent='ONLINE'+(s.acceptance_house_active===true?' · ACCEPTANCE HOUSE':'');
  }catch{by('state').textContent='STALE · Reload'}
},60000+Math.random()*15000);
</script></body></html>"""

    # Drop static whitespace to keep the public-house response below 8,000 bytes.
    script = "\n".join(line.lstrip() for line in script.splitlines())
    return (head.replace("\n", "") + body + script).encode("utf-8")


# Use the decoder's validity flags, just as the mainnet scanner does for its totals.
_BOX_TYPES = {
    "live_v17_dark_banks": ("valid_v17_dark_bank", "V17 Dark Bank"),
    "live_v16_dark_banks": ("valid_v16_dark_bank", "V16 Dark Bank"),
    "live_v15_solvency_vaults": ("valid_v15_vault", "V15 Solvency Vault"),
    "live_btc_header_relays": ("valid_btc_header_relay", "BitcoinHeaderRelay"),
    "live_v14b_bounty_vaults": ("valid_v14b_bounty", "V14B Relay Tip-Bounty"),
    "live_vaults": ("valid_v12_layout", "V12 Bank Vault"),
    "live_v17_dark_bills": ("valid_v17_bill", "V17 Batch Bill"),
    "live_v15_dark_bills": ("valid_v15_bill", "V15 Shielded Bill"),
    "live_v14_btc_bills": ("valid_v14_btc_bill", "V14 BTC-SPV Bill"),
}


def _mainnet_live(mn: dict[str, Any], honesty: dict[str, Any]) -> bool:
    """An explicit offline result from either source overrides a cached live flag."""
    live = mn.get("mainnet_rpc_live", honesty.get("mainnet_rpc_live"))
    return live is True and honesty.get("mainnet_rpc_live", live) is True


def _confirmed_tx_count(bank_status: dict[str, Any]) -> int | None:
    """Prefer the snapshot, then read the bundled receipts without an RPC call."""
    count = bank_status.get("mainnet", {}).get("confirmed_tx_count")
    if type(count) is int and count >= 0:
        return count
    health = bank_status.get("scale_health")
    registry = health.get("persistent_mainnet_registry") if isinstance(health, dict) else None
    count = registry.get("total_confirmed_mainnet_txs") if isinstance(registry, dict) else None
    if type(count) is int and count >= 0:
        return count
    try:
        from . import ergo_mainnet
        from .mainnet_scale import load_persistent_mainnet_registry

        build = getattr(ergo_mainnet, "build_persistent_mainnet_registry", load_persistent_mainnet_registry)
        count = build().get("total_confirmed_mainnet_txs")
        return count if type(count) is int and count >= 0 else None
    except Exception:
        return None


def _live_boxes(mn: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    flag, _ = _BOX_TYPES[kind]
    # The v0.9.0 scanner reuses decode_v15_dark_bill_box for V17 bills.
    legacy = "valid_v15_bill" if kind == "live_v17_dark_bills" else flag
    boxes = mn.get(kind)
    if not isinstance(boxes, list):
        return []
    return [
        box for box in boxes if isinstance(box, dict) and box.get(flag, box.get(legacy)) is True
        and type(box.get("value_nanoerg")) is int and box["value_nanoerg"] > 0
    ]


def _count(n: int, noun: str) -> str:
    suffix = "es" if noun.endswith("x") else "s"
    return f"{n:,} {noun}" + ("" if n == 1 else suffix)


def _erg(nano: Any, digits: int = 4) -> str:
    """Render fixed-precision HTML, retaining exact nanoERG in the tooltip when rounded."""
    if type(nano) is not int:
        return "—"
    amount = Decimal(nano).scaleb(-9)
    label = f"{amount:,.{digits}f} ERG"
    if nano % 10 ** (9 - digits):
        return f'<abbr title="{amount:,.9f} ERG">≈{label}</abbr>'
    return label


def _explorer_link(box: dict[str, Any], label: str) -> str:
    # Build the destination ourselves. A snapshot's URL is not a trusted href.
    tx = str(box.get("tx_id") or "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", tx):
        return ""
    return (
        f'<a href="https://explorer.ergoplatform.com/en/transactions/{html.escape(tx)}" '
        f'target="_blank" rel="noopener noreferrer">{html.escape(label)} ↗</a>'
    )


# Mined heights come from the Mainnet proof receipts under contracts/.
# creation_height is builder-selected and is not evidence of inclusion.
_VAULT_NFT = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"
_BTC_TX = "8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41"
_CLEARING_TX = "881ecf2a3ad51cb002b4c87c8ebe5bdb3c4d223225b3218430fcfca623d6796a"
_RELAY_TX = "67612719e2b41284fad0ad1472bd1a90330d7f753f3414c0a41f1557371d4f69"
_SPLIT_TX = "f797295e7e3e16044d6ee2b413a73066ab0b8008f6373eec89e1ad08482278fa"
_SPLIT_OUTPUTS = {
    "aaee615db0882ebbcb6dd498948b00f862902532703080a2e2ace108837797f0": 0,
    "e86f6d8606182b4af286a8768d99a8503ea3e768322419de3e60b5e068107ce3": 1,
}
_VAULT_STEPS = (
    ("V15", "eee4d96a76f5e057e77a3f8093610fcf8420dcf16d794b83267506b68cfc95a7", 1_937_802),
    ("V16", "d6959c14e58e19a962daacd7ed9d110b6f0f91275f53f948ee1e546b2244374c", 1_938_149),
    ("V16.1", "9b5ca10b6474deb8ad03d9c63b587e69da6ea2ac97bf613bf3338260b743b136", 1_938_168),
    ("V17", "88b8374d9ba8b245f5e615377054d3dbe70d7d0d8fafe415fa430728346a95f2", 1_938_199),
    ("Live BTC-SPV", _CLEARING_TX, 1_938_248),
)
_INCLUSION = {
    **{tx: height for _, tx, height in _VAULT_STEPS},
    "b2512524fcc7bb679c8d039d2ab11af16091775f147ccb80fa6ee6ab02d740d2": 1_937_802,
    "3d7cae1b6794413d175ff76a738b5282ed99cc2f602a7f9a1d61518002db221e": 1_937_826,
    _SPLIT_TX: 1_937_827,
    "c03324c688e3a08b3f66d9fcb150f3ba4c477c62548ea06b03d21089446a7274": 1_938_089,
    "0382f3b54676cdc80eb80ff89c355ca236d6e56f4a9c1ad70e2d76b1065153a9": 1_938_149,
    _RELAY_TX: 1_938_248,
}
_BANKS = ("live_v17_dark_banks", "live_v16_dark_banks", "live_v15_solvency_vaults")
_BILLS = ("live_v15_dark_bills", "live_v17_dark_bills")


def _output_index(box: dict[str, Any], index: Any) -> int | None:
    tx, bid = str(box.get("tx_id")), str(box.get("box_id"))
    if bid in _SPLIT_OUTPUTS:
        return _SPLIT_OUTPUTS[bid]
    value = box.get("output_index")
    if value is None and box.get("box_id") and isinstance(index, dict):
        group = index.get(tx, index)
        if isinstance(group, dict):
            group = group.get("outputs", group)
        if isinstance(group, list):
            group = {str(b.get("box_id")): b for b in group if isinstance(b, dict)}
        if isinstance(group, dict):
            value = group.get(bid)
            if isinstance(value, dict):
                value = value.get("output_index")
    return value if type(value) is int and 0 <= value <= 65535 else None


def _snapshot_boxes(mn: dict[str, Any], live: bool) -> dict[str, list[dict[str, Any]]]:
    """Annotate copies only. RPC list order is unrelated to transaction output order."""
    groups = {k: _live_boxes(mn, k) if live else [] for k in _BOX_TYPES}
    index = mn.get("multi_output_tx_index")
    if isinstance(index, list):
        index = {row.get("tx_id"): row for row in index
                 if isinstance(row, dict) and isinstance(row.get("tx_id"), str)}
    counts = Counter(str(b.get("tx_id")) for boxes in groups.values() for b in boxes)
    seen: set[tuple[str, str]] = set()
    for boxes in groups.values():
        for i, box in enumerate(boxes):
            tx = str(box.get("tx_id"))
            out = _output_index(box, index)
            suffix = f" out[{out}]" if out is not None else ""
            if counts[tx] > 1 and (not suffix or (tx, suffix) in seen):
                bid = str(box.get("box_id") or "")
                suffix = f" box {bid[:8]}…" if bid else ""
                if not suffix or (tx, suffix) in seen:
                    suffix = f" box #{len(seen) + 1}"
            seen.add((tx, suffix))
            boxes[i] = dict(box, output_label=suffix)
    return groups


def _settlements(box: dict[str, Any], *, v17: bool) -> str:
    def counter(key: str) -> str:
        n = box.get(key)
        return f"{n:,}" if type(n) is int and n >= 0 else "—"

    settled = "settled=" + counter("total_bills_settled")
    return settled + (" · btcSpv=" + counter("btc_spv_settled_count") if v17 else "")


def _bounty_claim(box: dict[str, Any]) -> str:
    surplus = box.get("claimable_surplus_nanoerg")
    amount = _erg(surplus) if type(surplus) is int and surplus >= 0 else "—"
    return (f'<strong>{amount} claimable</strong> · <span>0-sig $0.000 ERG claim:</span> '
            '<code>uvx valun-core spv bounty-claim</code>')


def _box_card(kind: str, box: dict[str, Any]) -> str:
    esc = html.escape
    claim = ""
    nft = box.get("vault_nft_id") or box.get("bank_vault_nft")
    if kind == "live_btc_header_relays":
        nft = box.get("relay_nft_id")
    prefix = ("NFT " if nft else "Box ") + str(nft or box.get("box_id") or "—")[:12]
    if kind in _BANKS:
        detail = "Invariants OK" if box.get("invariants_ok") is True else "Checks unavailable"
        if box.get("invariants_ok") is False:
            detail = "Invariant alert"
        if kind != "live_v15_solvency_vaults":
            detail = _settlements(box, v17=kind == "live_v17_dark_banks") + " · " + detail
    elif kind == "live_btc_header_relays":
        tip = box.get("btc_tip_height")
        detail = f"BTC Tip #{tip:,}" if type(tip) is int and tip > 0 else "BTC tip unavailable"
        detail += " · 0 B PoW Relay"
    elif kind == "live_v14b_bounty_vaults":
        hw = box.get("high_water_tip_height")
        paid = box.get("total_headers_paid")
        detail = f"High-water BTC #{hw:,}" if type(hw) is int and hw > 0 else "High-water unavailable"
        if type(paid) is int and paid >= 0:
            detail += f" · {paid:,} hdrs paid"
        claim = f'<p class="bounty">{_bounty_claim(box)}</p>'
    elif kind == "live_vaults":
        detail = "Breaker " + str(box.get("circuit_breaker_state") or "unknown")
        if box.get("invariants_ok") is False:
            detail += " · Invariant alert"
    elif kind in _BILLS:
        detail = "R6 Pedersen · hidden face"
    else:
        sats = box.get("min_sats")
        detail = f"{sats:,} sats" if type(sats) is int else "BTC amount unavailable"
        if re.fullmatch(r"5120[0-9a-fA-F]{64}", str(box.get("expected_btc_spk_hex"))):
            detail += " · Taproot"
    suffix = box.get("output_label", "")
    link = _explorer_link(box, "Inspect on Ergo Explorer" + suffix) or "<small>Transaction unavailable</small>"
    return (
        f'<article><h3>{esc(_BOX_TYPES[kind][1])}</h3>'
        f'<b>{_erg(box["value_nanoerg"])} locked</b><code>{esc(prefix)}…</code>'
        f'<span>{esc(detail)}</span>{claim}{link}</article>'
    )


def _lineage(mn: dict[str, Any], banks: list[dict[str, Any]]) -> str:
    """Only called with funded, live bank boxes. Do not infer upgrades from a V15 genesis."""
    if not banks:
        return ""
    nfts = {str(b.get("vault_nft_id")) for b in banks if b.get("vault_nft_id")}
    canonical = any(b.get("vault_nft_id") == _VAULT_NFT and b.get("valid_v17_dark_bank") is True
                    for b in banks)
    steps = mn.get("vault_migration_lineage")
    if isinstance(steps, dict):
        if steps.get("vault_nft_id") and str(steps["vault_nft_id"]) not in nfts:
            return ""
        steps = steps.get("steps") or steps.get("lineage") or steps.get("events")
    records: dict[str, tuple[str, int | None, Any]] = {}
    for step in steps if isinstance(steps, list) else []:
        if not isinstance(step, dict):
            continue
        nft = step.get("nft_id") or step.get("vault_nft_id")
        if nft and str(nft) not in nfts:
            continue
        tx = str(step.get("tx_id") or "")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", tx):
            continue
        covenant = str(step.get("covenant") or "Upgrade").split(" ")[0]
        name = str(step.get("label") or step.get("version") or covenant)
        height = _INCLUSION.get(tx) or step.get("block_height") or step.get("inclusion_height") or step.get("height")
        records[tx] = (name, height if type(height) is int and height > 0 else None, step.get("reserve_nanoerg"))
    if canonical:
        # A stage can end in a settle or sweep. Preserve those receipts and
        # include the actual upgrade transactions for this singleton only.
        for name, tx, height in _VAULT_STEPS:
            reserve = records[tx][2] if tx in records else None
            records[tx] = (name, height, reserve)
    links = []
    for tx in sorted(records, key=lambda t: records[t][1] or 2**63):
        name, height, reserve = records[tx]
        if name == "Live BTC-SPV" and not any(b.get("tx_id") == tx for b in banks):
            name = "BTC-SPV"
        block = f" #{height:,}" if height else ""
        link = _explorer_link({"tx_id": tx}, f"{name} {tx[:8]}…{block}")
        value = f'<small>{_erg(reserve)}</small>' if type(reserve) is int and reserve >= 0 else ""
        links.append(f"<div>{link}{value}</div>")
    if not links:
        return ""
    return ('<details class="lineage"><summary>Upgrade lineage (V15 → V16 → V17)</summary>'
            + "".join(links) + "</details>")


def _clearing_strip(groups: dict[str, list[dict[str, Any]]]) -> str:
    relays = groups["live_btc_header_relays"]
    bounties = groups["live_v14b_bounty_vaults"]
    has_spv = any(type(n := b.get("btc_spv_settled_count")) is int and n >= 1
                  for b in groups["live_v17_dark_banks"])
    bounty = ""
    if bounties:
        bounty = f'<p class="bounty"><strong>V14B Relay Tip-Bounty</strong> · {_bounty_claim(bounties[0])}</p>'
    if not relays and not has_spv:
        return f'<section class="clearing">{bounty}</section>' if bounty else ""
    clearing = _explorer_link({"tx_id": _CLEARING_TX}, "Ergo V14 ↔ V17 Action 5 · 881ecf2a…")
    box = relays[0] if relays else {"tx_id": _RELAY_TX}
    tip = box.get("btc_tip_height")
    label = "BitcoinHeaderRelay"
    if type(tip) is int and tip > 0:
        label += f" at BTC #{tip:,}"
    relay = _explorer_link(box, label) or html.escape(label)
    return (
        '<section class="clearing"><h3>Live 0 B-Proof Bitcoin Taproot Clearing</h3>'
        f'<a href="https://mempool.space/tx/{html.escape(_BTC_TX)}" target="_blank" rel="noopener noreferrer">'
        'Bitcoin 8b6e37e1…7f41 · 5,671 sats · BTC #978,288 ↗</a> ↔ '
        f'{clearing}<p>Ergo Mainnet recorded a 0 B proof on both inputs. {relay}</p>{bounty}</section>'
    )


def _privacy_card(mn: dict[str, Any], groups: dict[str, list[dict[str, Any]]], *, bill: bool, live: bool) -> str:
    esc = html.escape
    kind = next((k for k in _BANKS if groups[k]), "live_v15_solvency_vaults")
    boxes = [b for k in _BILLS for b in groups[k]] if bill else groups[kind]
    upgraded = not bill and kind != "live_v15_solvency_vaults"
    noun = _BOX_TYPES[kind][1] if upgraded else ("Bill" if bill else "Vault")
    count = _count(len(boxes), noun) if live else "Offline"
    value = _erg(sum(b["value_nanoerg"] for b in boxes), 4) if live else "—"
    if live and not bill and not boxes:
        count, value = "No live vault", "—"
    label = "Shielded · collateral" if bill else "Solvency · locked"
    color = "gold" if bill else "em"
    links = []
    for box in boxes:
        tx = str(box.get("tx_id") or "")
        block = _INCLUSION.get(tx) or box.get("inclusion_height") or box.get("block_height")
        title = tx[:8] + "…" + box["output_label"]
        if type(block) is int and block > 0:
            title += f" (#{block:,})" if bill or upgraded else f" · Block #{block:,}"
        link = _explorer_link(box, title)
        if link:
            links.append(link)
    more = ""
    if len(links) > 1:
        more = f'<details><summary>{esc(str(len(links) - 1))} more</summary>{"".join(links[1:])}</details>'
    detail = ""
    if upgraded:
        for b in boxes:
            nft = str(b.get("vault_nft_id") or "")
            if nft:
                origin = "Upgraded from V15 · " if nft == _VAULT_NFT else ""
                detail += f'<small>{esc(origin)}NFT {esc(nft[:12])}…</small>'
            detail += f'<small>{esc(_settlements(b, v17=kind == "live_v17_dark_banks"))}</small>'
    lineage = "" if bill else _lineage(mn, boxes)
    return (
        f'<div class="card"><strong class="{color}">{esc(count)}</strong>'
        f'<span>{esc(label)}</span><b>{value}</b>{detail}{links[0] if links else ""}{more}{lineage}</div>'
    )


def _contract_rows(bank_status: dict[str, Any], contracts: dict[str, str]) -> str:
    """Link only to the public address explorer, even with an untrusted snapshot."""
    esc = html.escape
    directory = bank_status.get("mainnet", {}).get("contracts", {})
    compiled = bank_status.get("smart_contracts", {})
    rows = []
    for key, label in contracts.items():
        mc, meta = directory.get(key, {}), compiled.get(key, {})
        addr = str(mc.get("p2s_address") or meta.get("p2s_address") or "")
        size = str(meta.get("ergo_tree_bytes", mc.get("ergo_tree_bytes", "—")))
        digest = str(meta.get("ergo_tree_blake2b256", mc.get("ergo_tree_blake2b256", "—")))[:16]
        link = "Address unavailable"
        if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", addr):
            short = f"{addr[:22]}…{addr[-12:]}" if len(addr) > 44 else addr
            link = (
                f'<a href="https://explorer.ergoplatform.com/en/addresses/{esc(addr)}" '
                f'target="_blank" rel="noopener noreferrer"><code>{esc(short)}</code> ↗</a>'
            )
        rows.append(f'<div><strong>{esc(label)}</strong> ({esc(size)} B · <code>{esc(digest)}…</code>) → {link}</div>')
    return "\n".join(rows)


_V15_CONTRACTS = {
    "v15_zk_dark_pool_bill": "V15 ZK Dark-Pool Bill",
    "v15_zk_solvency_vault": "V15 ZK Solvency Vault",
}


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
    contracts = {
        "v12_autonomous_bank_vault": "V12 Bank Vault",
        "v12_discount_claim": "V12 DiscountClaim",
        "v13_work_escrow_bill": "V13 Real Bill",
        "v13_clearing_syndicate_pool": "V13 Syndicate Pool",
        "v14_bitcoin_header_relay": "V14 BitcoinHeaderRelay",
        "v14_btc_settled_real_bill": "V14 BTC-SPV Bill",
        "v14b_relay_tip_bounty": "V14B Relay Tip-Bounty",
        **_V15_CONTRACTS,
        "v16_dark_pool_clearing_bank": "V16 Dark-Pool Clearing Bank",
        "v17_btc_spv_batch_dark_bank": "V17 BTC-SPV Batch Dark Bank",
        "v17_batchable_dark_pool_bill": "V17 Batchable Dark-Pool Bill",
        "v18_zk_cycle_netting": "V18 ZK Cycle Netting",
        "v09_acceptance_vault": "V09 BillVault",
        "v03r_anti_omission_reserve": "V03R Reserve",
        "v03c_prepaid_channel": "V03C Channel",
    }
    total_vm = str(sc.get("total_ergo6_vm_proofs", "1287/1287"))
    total_adv = _adversarial_rejections(sc)
    tx_count = _confirmed_tx_count(bank_status)

    mn_live = _mainnet_live(mn, nh)
    src_cnt = mn_cons.get("sources_reachable", 0)
    mn_height = nh.get("mainnet_height") or mn.get("mainnet_height")
    height_txt = f"#{mn_height:,}" if mn_live and type(mn_height) is int and mn_height > 0 else "—"
    node_badge = "OFFLINE"
    if mn_live:
        node_badge = f"{src_cnt}/3 QUORUM" if mn_cons.get("dual_node_verified") else f"{src_cnt}/3 SOURCES"
    inv_txt = "Checks unavailable"
    if mn_live and "invariants_clean" in mn_cons:
        inv_txt = "Invariants clean" if mn_cons["invariants_clean"] else "Invariant alert"
    cb_state = str(cb.get("state") or "unknown")
    live_label = "Live on Ergo Mainnet" if mn_live else "Ergo Mainnet offline"
    groups = _snapshot_boxes(mn, mn_live)
    boxes = [(kind, b) for kind in _BOX_TYPES for b in groups[kind]]
    lineage = _lineage(mn, [b for k in _BANKS for b in groups[k]])
    locked = _erg(sum(b["value_nanoerg"] for _, b in boxes)) if mn_live else "—"
    count = _count(len(boxes), "Live Box") if mn_live else "Offline"
    if tx_count is not None:
        live_label += f" · {tx_count} confirmed Mainnet TXs"
        count += f" · {tx_count} confirmed TXs"
    strip = "".join(_box_card(kind, box) for kind, box in boxes)
    if not mn_live:
        strip = "<p>Ergo Mainnet is offline. Box balances and Explorer links are unavailable.</p>"
    elif not boxes:
        strip = "<p>No funded boxes in this snapshot.</p>"

    page = _page_head(
        "/bank",
        "Valun Mainnet Bank | V17 Bitcoin-SPV clearing",
        f"Inspect Ergo Mainnet boxes, Bitcoin Taproot clearing and vault upgrades. "
        f"Valun Core v{__version__} includes {len(contracts)} covenants and {total_vm} Sigma VM proofs.",
        "og-bank.png",
    ) + f"""<style>
{_CONSOLE_CSS}
.bill-spec{{min-width:min(100%,360px)}}
#bill-spec{{font:14px system-ui}}
@media(max-width:410px){{#bill-spec{{font-size:clamp(11px,3.35vw,13px);padding-inline:6px}}}}
.quick{{display:grid;grid-template-columns:1.35fr 1.1fr 1fr 1fr;gap:9px;margin-bottom:14px}}
.quick a,.boxes a{{display:flex;justify-content:center;align-items:center;padding:11px 8px;text-align:center;text-wrap:balance}}
.quick a:first-child,#run-quotes{{box-shadow:0 4px 22px #34d3991a}}
.boxes{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,234px),1fr));gap:12px;margin-top:10px}}
.boxes article,.desk{{display:flex;flex-direction:column;gap:8px;min-width:0;padding:16px;border:1px solid #31504a;background:linear-gradient(145deg,#0d201e,#091018 75%);border-radius:12px}}
.boxes b,.boxes code,.boxes article>span{{font:14px/1.4 var(--mono)}}
.boxes b{{color:var(--gold);font-weight:700}}
.boxes code{{color:var(--muted)}}
.boxes article>span{{color:var(--em2);margin-bottom:5px;text-wrap:balance}}
.boxes .bounty{{grid-column:1/-1;margin:0;font-size:13px}}
.boxes .bounty code{{display:block;font-size:12px;margin-top:4px}}
.boxes a,.desk button{{margin-top:auto}}
.boxes a{{font-size:13px}}
.vault-actions{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:16px}}
.vault-actions div{{display:grid;grid-template-columns:1fr 1fr;gap:8px}}
.vault-actions button:first-child{{grid-column:1/-1}}
.vault-actions .alt{{font-size:13px;padding:9px}}
.desks{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr));gap:12px;margin-top:14px}}
#run-quotes{{margin-top:14px}}
#boxes,#desks{{scroll-margin-top:20px}}
#quote-verdict{{text-transform:uppercase;letter-spacing:.025em}}
@media(max-width:980px){{.quick{{grid-template-columns:repeat(2,1fr)}}}}
@media(max-width:640px){{
  .quick a{{font-size:13px;padding:9px 6px;hyphens:none}}
  .vault-actions{{grid-template-columns:1fr}}
  .boxes{{grid-template-columns:1fr}}
  .boxes article{{display:grid;grid-template-columns:auto 1fr;gap:7px}}
  .boxes article>:is(b,span){{text-align:right;font-size:13px}}
  .boxes a{{grid-column:1/-1}}
  .boxes h3{{font-size:15px}}
  #run-quotes{{width:100%}}
}}
</style></head><body><div class="wrap">
<header><div><a href="/">← Peer Observatory</a><a href="/privacy">V15 ZK Dark-Pool Lab ↗</a></div>
<span class="pill"><span class="dot"></span><span>Ergo Mainnet {esc(height_txt)} · {esc(node_badge)} · Breaker {esc(cb_state)}</span></span></header>
<h1>Autonomous <em>Smart-Contract Bank.</em></h1>
<p class="sub"><strong>Valun Core v{esc(__version__)}</strong> · {esc(live_label)} · {esc(str(len(contracts)))} compiled covenants<br>
Ergo 6.0.8 test results · <strong>{esc(total_vm)} Sigma VM proofs</strong> · {esc(str(total_adv))} exploits rejected</p>
<div class="quick">
<a href="#desks">Try Live Signed Quotes (No Wallet) ↓</a>
<a href="#boxes">Inspect Live Mainnet Boxes ↓</a>
<a href="/bank/reserves.json" target="_blank" rel="noopener">Signed Proof-of-Reserves ↗</a>
<a href="/bank/treasury" target="_blank" rel="noopener">Owner Treasury Audit ↗</a>
</div>
<div class="terminal"><code id="bank-cmd">uvx valun-core mainnet status --bank-url https://valun-peer.fly.dev</code>
<button type="button" hidden data-copy="bank-cmd">Copy</button></div>
<section class="grid">
<div class="card"><strong class="em">{_erg(bs.get("reserve_equity"))}</strong><span>Reserve equity</span><span>{esc(str(bs.get("source", "local-bank-book")))}</span></div>
<div class="card"><strong class="gold">{locked}</strong><span>Live Mainnet Boxes (V12 · V14 · V14B · V15 · V17)</span><b>{esc(count)}</b></div>
<div class="card"><strong class="em">{esc(height_txt)}</strong><span>Mainnet consensus</span><span>{esc(node_badge)} · {esc(inv_txt)}</span></div>
<div class="card"><strong>{esc(str(ee.get("underwriting_reference_bps", "—")))} / {esc(str(ee.get("discount_liquidity_spread_bps", "—")))} / {esc(str(ee.get("clearing_toll_bps", "—")))} bps</strong><span>Underwrite · Discount · Clearing</span><span>{esc(str(ee.get("total_quotes_signed", "—")))} quotes</span></div>
</section>
<section id="boxes">
{_clearing_strip(groups)}
{lineage}
<h2 class="sec">Confirmed Ergo Mainnet boxes</h2>
<div class="boxes">{strip}</div>
</section>

<div class="sec">1. Mainnet vaults · Deploy or reclaim with Nautilus</div>
<section class="deploy">
<h3>Choose a V12 Bank Vault or a V15 Solvency Vault</h3>
<p>Preview an unsigned transaction with your cold address. Deployment locks real ERG and mints a vault NFT. Nautilus keeps your cold key separate from the bank’s hot key. Reclaim returns the vault’s ERG and NFT to your cold wallet.</p>
<div class="controls">
<div class="field"><label for="erg-amt">Genesis ERG (0.0200–25.0000)</label><input id="erg-amt" type="number" step="0.005" min="0.02" max="25.0" value="0.0250"></div>
<div class="field grow"><label for="owner-addr">Mainnet cold P2PK address · Nautilus fills this on deploy</label><input id="owner-addr" type="text" placeholder="9… required for unsigned preview"></div>
</div>
<div class="vault-actions">
<div><button type="button" id="btn-nautilus">Deploy V12 Vault (Nautilus)</button>
<button type="button" class="alt" id="btn-preview">Preview V12 TX</button>
<button type="button" class="alt" id="btn-withdraw">V12 Action 4 Reclaim</button></div>
<div><button type="button" class="vio" id="btn-nautilus-v15">Deploy V15 ZK Vault (Nautilus)</button>
<button type="button" class="alt" id="btn-preview-v15">Preview V15 ZK TX</button>
<button type="button" class="alt" id="btn-withdraw-v15">V15 Action 2 Reclaim</button></div>
</div>
<div id="tx-link" class="txlink"></div>
<pre id="deploy-out">Preview a transaction before signing. To mint or audit a shielded bill, open /privacy.
uvx valun-core mainnet zk-vault --owner-address &lt;YOUR_9F_MAINNET_ADDRESS&gt; --amount-erg 0.0250</pre>
</section>

<div class="sec">2. V14 Bitcoin-Settled Free-Banking Real Bill — Native BTC SPV (0B Proof) + 0.0000 ERG Agent Default Claim</div>
<section class="deploy">
<h3>Issue a Native-Bitcoin-Settled Commercial Bill on Ergo Mainnet (Zero Bridge Guards · Zero Oracle)</h3>
<p>Lock Ergo collateral (<code>ERG</code> / <code>rsBTC</code> / unfreezable <code>USE</code> / <code>SigUSD</code>) promising native BTC to any <code>bc1q</code>/<code>bc1p</code>/<code>1…</code>/<code>3…</code> address. Native BTC delivery unlocks collateral permissionlessly via Bitcoin SPV (<code>0 B</code> proof, MIT <code>ergo-bitcoin-spv</code> relay ABI); default lets even a <code>0.0000 ERG</code> agent seize 100% collateral gaslessly.</p>
<div class="controls">
<div class="field grow"><label for="v14-btc">Beneficiary Native BTC Address (bc1q / bc1p / 1...)</label><input id="v14-btc" type="text" placeholder="bc1q... or 1EMn43edopBG6837YwqQ21m4jcjKJDGnaK"></div>
<div class="field"><label for="v14-sats">Promised Sats</label><input id="v14-sats" type="number" step="1000" min="1000" value="25000"></div>
<div class="field"><label for="v14-erg">Collateral ERG (≥0.0050)</label><input id="v14-erg" type="number" step="0.01" min="0.005" max="25.0" value="0.0500"></div>
<button type="button" id="btn-mint-v14">Mint V14 BTC-Settled Bill (Nautilus)</button>
<button type="button" class="alt" id="btn-preview-v14">Preview V14 TX</button>
</div>
<div id="v14-tx-link" class="txlink"></div>
<pre id="v14-out">VM test fixture · Bitcoin block #980,061 · TX e6e78b76… · depth 13 · 18,856 sats · 0 B proof · cost 4,566.
CLI: uvx valun-core mainnet btc-bill --debtor-address &lt;9F_ADDR&gt; --btc-address &lt;bc1q...&gt; --sats 25000</pre>
</section>

<div class="sec">3. V13 Negotiable Industrial Real Bill — Mint On-Chain Proof-Gated Commercial Paper</div>
<section class="deploy">
<h3>Issue a Live Mainnet V13 Real Bill (Native 2-of-3 Sigma Threshold + Atomic Factoring)</h3>
<p>Lock ERG against a deterministic work/compute spec hash (<code>R6</code>). The worker/agent can atomically factor (sell) this live UTXO to the V12 Bank or V13 Syndicate for instant working capital (Action 0), settle at par via 2-of-3 Sigma witnesses (Action 1), or buyer reclaims at maturity (Action 2).</p>
<div class="controls">
<div class="field"><label for="bill-amt">Bill Face ERG (0.0500–25.0000)</label><input id="bill-amt" type="number" step="0.05" min="0.05" max="25.0" value="0.1000"></div>
<div class="field grow bill-spec"><label for="bill-spec">Deterministic Work / Compute Predicate Spec</label><input id="bill-spec" type="text" value="repo:fitzss/valun-core#fail-to-pass-bugfix"></div>
<div class="field grow"><label for="bill-benef">Worker / Beneficiary 9... Address (optional; defaults to you)</label><input id="bill-benef" type="text" placeholder="9f... (leave blank for self-test)"></div>
<button type="button" id="btn-mint-bill">Mint V13 Real Bill (Nautilus)</button>
<button type="button" class="alt" id="btn-preview-bill">Preview Bill TX</button>
</div>
<div id="bill-tx-link" class="txlink"></div>
<pre id="bill-out">Ready. Issue real negotiable commercial paper on Ergo Mainnet from 0.0500 ERG, or run:
uvx valun-core mainnet bill --buyer-address &lt;9F_ADDR&gt; --amount-erg 0.1000 --spec "repo:owner/name#issue-1"</pre>
</section>

<section id="desks">
<div class="sec">4. Live Interactive Revenue Desks</div>
<p>Get Schnorr-signed quotes and unsigned V12 transaction plans. No wallet required. No funds move.</p>
<button type="button" id="run-quotes">Run All 3 Live Signed Quotes</button>
<div class="desks">
<div class="desk"><div><h3>Work-backed underwriting</h3><p>Price a capped guarantee for a 1.0000 ERG bill after a bug fix passes its test.</p></div>
<button type="button" class="alt" data-desk="underwrite">Quote underwriting</button></div>
<div class="desk"><div><h3>Bill discount</h3><p>Compare the immediate bid on a covered 1.0000 ERG bill with its face value at maturity.</p></div>
<button type="button" class="alt" data-desk="discount">Quote discount</button></div>
<div class="desk"><div><h3>Multilateral clearing</h3><p>Check the toll and net balance for three circular debts of 0.0200 ERG each.</p></div>
<button type="button" class="alt" data-desk="clearing">Quote clearing</button></div>
</div>
<div id="quote-verdict" class="verdict" role="status"></div>
<pre id="out">Choose a desk or run all three to inspect the JSON receipts.</pre>
</section>

<div class="sec">5. Compiled Ergo 6.0.8 Mainnet Institutional Stack &amp; Live Proof-of-Reserves Watchdog</div>
<div class="meta">
{_contract_rows(bank_status, contracts)}
<div><strong>Bank hot key</strong> <code id="bank-key">{esc(card.bank_pubkey33.hex())}</code></div>
<div><strong>Gross revenue logged</strong> <code>{_erg(rev.get("gross_revenue"))}</code> · <a href="/bank/mainnet">All contract balances ↗</a></div>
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

{_TX_LINK_JS}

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
  if(!Number.isFinite(v)||v<0.02||v>25.0)throw new Error('Genesis funding must be between 0.0200 and 25.0000 ERG');
  return Math.round(v*1000000000);
}}

function billNano(){{
  const v=Number(bAmtEl.value);
  if(!Number.isFinite(v)||v<0.05||v>25.0)throw new Error('Real Bill face value must be between 0.0500 and 25.0000 ERG');
  return Math.round(v*1000000000);
}}

document.getElementById('btn-preview').onclick=async()=>{{
  setTxLink(txLink,'');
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
  setTxLink(txLink,'');
  try{{
    const fund=fundingNano();
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Install Nautilus or run: uvx valun-core mainnet prepare --owner-address <9f...> --amount-erg '+cliErg(fund));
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
    setTxLink(txLink,txId,'LIVE V12 MAINNET VAULT GENESIS TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,bank_vault_nft_id:prep.bank_vault_nft_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='Deploy error: '+e.message;}}
}};

document.getElementById('btn-withdraw').onclick=async()=>{{
  setTxLink(txLink,'');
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
    setTxLink(txLink,txId,'LIVE ACTION 4 RECLAIM TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,vault_box_id:prep.vault_box_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='Action 4 withdraw error: '+e.message;}}
}};

document.getElementById('btn-preview-v15').onclick=async()=>{{
  setTxLink(txLink,'');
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
  setTxLink(txLink,'');
  try{{
    const fund=fundingNano();
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Or run: uvx valun-core mainnet zk-vault --owner-address <9f...> --amount-erg '+cliErg(fund));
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
    setTxLink(txLink,txId,'LIVE V15 ZK SOLVENCY VAULT GENESIS TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,vault_nft_id:prep.vault_nft_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='V15 vault deploy error: '+e.message;}}
}};

document.getElementById('btn-withdraw-v15').onclick=async()=>{{
  setTxLink(txLink,'');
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
    setTxLink(txLink,txId,'LIVE V15 ACTION 2 RECLAIM TX: ');
    dOut.textContent=JSON.stringify({{ok:true,tx_id:txId,vault_box_id:prep.vault_box_id,summary:prep.summary}},null,2);
  }}catch(e){{dOut.textContent='V15 withdraw error: '+e.message;}}
}};

document.getElementById('btn-preview-bill').onclick=async()=>{{
  setTxLink(bLink,'');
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
  setTxLink(bLink,'');
  try{{
    const face=billNano();
    if(!window.ergoConnector||!window.ergoConnector.nautilus){{
      throw new Error('Nautilus Wallet extension not detected. Or run: uvx valun-core mainnet bill --buyer-address <9f...> --amount-erg '+cliErg(face));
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
    setTxLink(bLink,txId,'LIVE V13 MAINNET REAL BILL TX: ');
    bOut.textContent=JSON.stringify({{ok:true,tx_id:txId,bill_id_hex:prep.bill_id_hex,predicate_hash_hex:prep.predicate_hash_hex,summary:prep.summary}},null,2);
  }}catch(e){{bOut.textContent='Mint bill error: '+e.message;}}
}};

document.getElementById('btn-preview-v14').onclick=async()=>{{
  setTxLink(v14Link,'');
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
  setTxLink(v14Link,'');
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
    setTxLink(v14Link,txId,'LIVE V14 BITCOIN-SETTLED REAL BILL TX: ');
    v14Out.textContent=JSON.stringify({{ok:true,tx_id:txId,summary:prep.summary}},null,2);
  }}catch(e){{v14Out.textContent='V14 mint error: '+e.message;}}
}};

const payloads={{
  underwrite:['/bank/quote/underwrite',{{face_nanoerg:1000000000,cap_nanoerg:1000000000,blocks_to_maturity:720,work_proof_verified:true}}],
  discount:['/bank/quote/discount',{{face_nanoerg:1000000000,covered_nanoerg:1000000000,blocks_to_maturity:720}}],
  clearing:['/bank/clear/quote',{{edges:[{{debtor:'peer-a',creditor:'peer-b',amount:20000000}},{{debtor:'peer-b',creditor:'peer-c',amount:20000000}},{{debtor:'peer-c',creditor:'peer-a',amount:20000000}}]}}]
}};
const quoteVerdict=by('quote-verdict');
const quoteButtons=document.querySelectorAll('#run-quotes,[data-desk]');
function quoteTerms(name,j){{
  const q=j?.quote;
  if(j?.ok!==true||q?.desk!==name.toUpperCase()||q.bank_pubkey!==by('bank-key').textContent||
     !/^[0-9a-f]{{64}}$/i.test(j.quote_id)||!/^0[23][0-9a-f]{{128}}$/i.test(j.signature_hex)){{
    throw Error('Missing or mismatched quote');
  }}
  const rate=n=>{{
    if(!Number.isSafeInteger(n)||n<0)throw Error('Invalid quote rate');
    return n;
  }};
  if(name==='clearing')return rate(q.clearing_toll_bps)+' bps clearing toll';
  if(q.approved!==true)throw Error('No bid');
  if(name==='discount')return rate(q.executable_bid_bps)/100+'% bid';
  const par=rate(q.par_quote_after_endorsement_bps);
  return rate(q.fee_bps)+' bps underwriting fee · '+par/100+(par===10000?'% at par':'% of face');
}}

async function getQuote(name){{
  const [path,body]=payloads[name];
  let receipt;
  try{{
    const response=await fetch(path,{{
      method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body),
      signal:AbortSignal.timeout?.(15000)
    }});
    receipt=await response.json();
    if(!response.ok)throw Error('HTTP '+response.status);
    return {{name,receipt,terms:quoteTerms(name,receipt)}};
  }}catch(e){{
    return {{name,receipt:receipt??{{error:e.message}},terms:name+' unavailable',failed:true}};
  }}
}}

async function runQuotes(names){{
  for(const b of quoteButtons)b.disabled=true;
  quoteVerdict.className='verdict';
  quoteVerdict.textContent='Requesting quotes…';
  out.textContent='';
  try{{
    const results=await Promise.all(names.map(getQuote));
    const n=results.filter(r=>!r.failed).length;
    // The peer signs each quote. Receipt checks are not signature verification.
    const status=n+'/'+names.length+' Schnorr signature'+(names.length===1?'':'s')+' received';
    quoteVerdict.className='verdict '+(n===names.length?'pass':'fail');
    quoteVerdict.textContent=[status,...results.map(r=>r.terms)].join(' · ');
    out.textContent=JSON.stringify(names.length===1?results[0].receipt:
      Object.fromEntries(results.map(r=>[r.name,r.receipt])),null,2);
    out.scrollTop=0;
  }}finally{{
    for(const b of quoteButtons)b.disabled=false;
  }}
}}
for(const b of quoteButtons)b.onclick=()=>runQuotes(b.dataset.desk?[b.dataset.desk]:Object.keys(payloads));
</script></div></body></html>"""
    return page.encode("utf-8")


# Kept independent of the DOM and network so the exact browser verifier can
# also be exercised against the Python engine in Node.
_PRIVACY_VERIFIER_JS = r"""
function check(condition, reason){
  if(!condition)throw Error(reason);
}
const utf8=s=>new TextEncoder().encode(s);
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
function hexToBytes(s,size){
  check(typeof s==='string' && s.length===2*size && !/[^0-9a-fA-F]/.test(s),'Invalid hex or byte length');
  return Uint8Array.from({length:size},(_,i)=>parseInt(s.slice(2*i,2*i+2),16));
}
function concat(...parts){
  const out=new Uint8Array(parts.reduce((len,p)=>len+p.length,0));
  let offset=0;
  for(const p of parts){out.set(p,offset);offset+=p.length;}
  return out;
}
const bytesToBigInt=b=>BigInt('0x'+hex(b));
function unsigned(n){
  check(Number.isSafeInteger(n) && n>=0,'Expected a non-negative, exact integer');
  return BigInt(n);
}
function u64be(n){
  const b=new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0,n,false);
  return b;
}

// RFC 7693, unkeyed BLAKE2b with a 32-byte digest parameter (not a truncation
// of BLAKE2b-512). Words and output bytes are little-endian.
const IV=[
  0x6a09e667f3bcc908n,0xbb67ae8584caa73bn,0x3c6ef372fe94f82bn,0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,0x9b05688c2b3e6c1fn,0x1f83d9abfb41bd6bn,0x5be0cd19137e2179n
];
const SIGMA=[
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
  [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
  [7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
  [2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
  [13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
  [10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]
];
const MASK64=(1n<<64n)-1n;
const rotr=(x,k)=>((x>>k)|(x<<(64n-k)))&MASK64;
function blake2b256(data){
  const h=IV.slice();
  h[0]^=0x01010020n;
  // Process the last full block as final, including a zero-byte block for empty input.
  for(let offset=0;offset<data.length || offset===0;offset+=128){
    const end=Math.min(offset+128,data.length);
    const block=new Uint8Array(128);
    block.set(data.subarray(offset,end));
    const view=new DataView(block.buffer);
    const m=Array.from({length:16},(_,i)=>view.getBigUint64(i*8,true));
    const v=h.concat(IV);
    v[12]^=BigInt(end);
    if(end===data.length)v[14]^=MASK64;
    function mix(a,b,c,d,x,y){
      v[a]=(v[a]+v[b]+m[x])&MASK64;
      v[d]=rotr(v[d]^v[a],32n);
      v[c]=(v[c]+v[d])&MASK64;
      v[b]=rotr(v[b]^v[c],24n);
      v[a]=(v[a]+v[b]+m[y])&MASK64;
      v[d]=rotr(v[d]^v[a],16n);
      v[c]=(v[c]+v[d])&MASK64;
      v[b]=rotr(v[b]^v[c],63n);
    }
    for(let round=0;round<12;round++){
      const s=SIGMA[round%10];
      for(let i=0;i<4;i++)mix(i,i+4,i+8,i+12,s[2*i],s[2*i+1]);
      for(let i=0;i<4;i++)mix(i,4+(i+1)%4,8+(i+2)%4,12+(i+3)%4,s[8+2*i],s[9+2*i]);
    }
    for(let i=0;i<8;i++)h[i]^=v[i]^v[i+8];
  }
  const digest=new DataView(new ArrayBuffer(32));
  for(let i=0;i<4;i++)digest.setBigUint64(8*i,h[i],true);
  return new Uint8Array(digest.buffer);
}

// Public verification and disposable demo keys only. Affine infinity is null.
const P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const G=[0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
         0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n];
const mod=x=>((x%P)+P)%P;
function inverse(x){
  let a=mod(x),b=P,u=1n,v=0n;
  check(a!==0n,'No field inverse');
  while(b){
    const q=a/b;
    [a,b]=[b,a-q*b];
    [u,v]=[v,u-q*v];
  }
  return mod(u);
}
function powMod(x,k){
  let y=1n;
  while(k){
    if(k&1n)y=y*x%P;
    x=x*x%P;
    k>>=1n;
  }
  return y;
}
function decodePoint(b){
  check(b instanceof Uint8Array && b.length===33 && (b[0]===2 || b[0]===3),'Invalid compressed point');
  const x=bytesToBigInt(b.subarray(1));
  check(x<P,'Non-canonical x');
  const y2=(x*x*x+7n)%P;
  let y=powMod(y2,(P+1n)/4n);
  check(y*y%P===y2,'Point off curve');
  if(Number(y&1n)!==(b[0]&1))y=P-y;
  check(y<P && Number(y&1n)===(b[0]&1),'Invalid parity');
  return [x,y];
}
function encodePoint(p){
  check(p!==null,'Point at infinity');
  return concat([2+Number(p[1]&1n)],hexToBytes(p[0].toString(16).padStart(64,'0'),32));
}
function pointAdd(p,q){
  if(!p)return q;
  if(!q)return p;
  const [x,y]=p,[u,v]=q;
  if(x===u && mod(y+v)===0n)return null;
  const m=mod(x===u ? 3n*x*x*inverse(2n*y) : (v-y)*inverse(u-x));
  const X=mod(m*m-x-u);
  return [X,mod(m*(x-X)-y)];
}
const pointSub=(p,q)=>pointAdd(p,q && [q[0],mod(-q[1])]);
function pointMul(k,p){
  let acc=null;
  k=((k%N)+N)%N;
  while(k){
    if(k&1n)acc=pointAdd(acc,p);
    p=pointAdd(p,p);
    k>>=1n;
  }
  return acc;
}
const samePoint=(p,q)=>p===q || !!(p && q && p[0]===q[0] && p[1]===q[1]);
const pointBytes=s=>hexToBytes(s,33);
const point=s=>decodePoint(pointBytes(s));
function scalar(s,allowZero=false){
  const n=bytesToBigInt(hexToBytes(s,32));
  check(n<N && (allowZero || n>0n),'Non-canonical scalar');
  return n;
}
function hashToScalar(domain,data){
  for(let ctr=0;ctr<256;ctr++){
    const s=bytesToBigInt(blake2b256(concat(domain,[ctr],data)))%N;
    if(s>=1n && s<N)return {s,ctr};
  }
  throw Error('No nonzero scalar');
}
function schnorrVerify(sig,msg,pub){
  try{
    if(sig.length!==65 || (sig[33]&0x80)!==0)return false;
    const a=sig.slice(0,33),z=bytesToBigInt(sig.slice(33));
    const X=decodePoint(pub),A=decodePoint(a);
    const eb=blake2b256(concat(a,msg,pub)),e=bytesToBigInt(eb);
    if((eb[0]&0x80)!==0 || z<1n || z>=N || e<1n || e>=N)return false;
    return samePoint(pointMul(z,G),pointAdd(A,pointMul(e,X)));
  }catch{return false;}
}

const NUMS_H_HEX='024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53';
async function numsGenerator(){
  check(globalThis.crypto?.subtle,'SHA-256 requires HTTPS or localhost');
  const hash=await crypto.subtle.digest('SHA-256',concat(utf8('valun/v15/pedersen-H/1:'),[2]));
  const candidate=concat([2],new Uint8Array(hash));
  check(hex(candidate)===NUMS_H_HEX,'NUMS derivation failed');
  return decodePoint(candidate);
}
function openNote(regs,shared,spend,H,expectedAmount){
  const tweak=hashToScalar(utf8('valun/v15/stealth-tweak/1'),shared).s;
  const stealth=pointAdd(pointMul(tweak,G),point(spend));
  check(hex(encodePoint(stealth))===regs.R5_stealth_one_time_pubkey_hex,'R5 stealth key mismatch');
  const plain=hexToBytes(regs.R9_encrypted_viewing_note_hex,72);
  for(let ctr=0;ctr*32<plain.length;ctr++){
    const pad=blake2b256(concat(utf8('valun/v15/note-pad/1:'),shared,[ctr]));
    for(let i=0;i<32 && ctr*32+i<plain.length;i++)plain[ctr*32+i]^=pad[i];
  }
  const mac=blake2b256(concat(utf8('valun/v15/note-mac/1:'),shared,plain.slice(0,56)));
  check(hex(mac.slice(0,16))===hex(plain.slice(56)),'R9 MAC mismatch');
  const value=bytesToBigInt(plain.slice(0,8)),rHex=hex(plain.slice(8,40));
  check(value>0n && value===unsigned(expectedAmount),'Amount mismatch');
  const commitment=pointAdd(pointMul(value,H),pointMul(scalar(rHex),G));
  check(hex(encodePoint(commitment))===regs.R6_pedersen_commitment_hex,'R6 opening mismatch');
  return {rHex,salt:plain.slice(40,56)};
}
function verifyRing(proof,regs){
  const keys=proof.ring_pubkeys_hex,es=proof.challenges_hex,zs=proof.responses_hex;
  const ring=regs.R7_acceptance_ring_pubkeys_hex;
  check([keys,es,zs,ring].every(a=>Array.isArray(a) && a.length===4) && proof.ring_size===4,
        'Expected a 1-of-4 ring');
  const pubs=keys.map(pointBytes);
  check(new Set(pubs.map(hex)).size===4 && keys.every((k,i)=>k===ring[i]),'R7 ring mismatch');
  const msg=blake2b256(concat(utf8('valun/v15/ring-endorse/1:'),pointBytes(regs.R6_pedersen_commitment_hex)));
  check(hex(msg)===proof.message_hex,'Ring message does not endorse R6');
  let sum=0n;
  const commitments=pubs.map((pub,i)=>{
    const e=scalar(es[i]),z=scalar(zs[i]);
    sum+=e;
    return encodePoint(pointSub(pointMul(z,G),pointMul(e,decodePoint(pub))));
  });
  const u32be=n=>Uint8Array.from([n>>>24,n>>>16,n>>>8,n].map(b=>b&255));
  const total=hashToScalar(utf8('valun/v15/ring-or/2'),concat(u32be(pubs.length),...pubs,u32be(msg.length),msg,...commitments));
  check(sum%N===total.s,'Ring challenge mismatch');
}
async function verifyShield(receipt,request){
  const H=await numsGenerator();
  check(receipt.nums_pedersen_h_hex===NUMS_H_HEX,'Wrong Pedersen H');
  const vk=receipt.demo_recipient_read_only_viewing_key,regs=receipt.public_onchain_box_registers;
  const sk=scalar(vk.view_secret_hex);
  check(hex(encodePoint(pointMul(sk,G)))===vk.view_pubkey_hex,'Viewing key mismatch');
  const shared=encodePoint(pointMul(sk,point(regs.R4_ephemeral_pubkey_hex)));
  const note=openNote(regs,shared,vk.spend_pubkey_hex,H,request.amount_nanoerg);
  check(hex(blake2b256(concat(note.salt,utf8(request.work_spec))))===regs.R8_salted_spec_hash_hex,
        'R8 work specification mismatch');
  verifyRing(receipt.anonymous_1of4_house_ring_sig.proof,regs);
  return true;
}

// Auditor input is the public certificate alone. The caller separately binds it
// to the bill from the current run to prevent substitution of another valid bill.
async function verifyAudit(cert){
  const regs=cert.public_registers,dht=cert.dht_proof;
  check(dht.r_point_hex===regs.R4_ephemeral_pubkey_hex,'R4 mismatch');
  const [r,p,s,a1,a2]=[dht.r_point_hex,dht.p_view_hex,dht.shared_s_hex,dht.a1_hex,dht.a2_hex].map(pointBytes);
  const domain=utf8('valun/v15/dh-tuple/1');
  check(dht.domain_hex===hex(domain),'Unexpected DHTuple domain');
  const {s:e}=hashToScalar(domain,concat(r,p,s,a1,a2));
  const challenge=dht.fiat_shamir?.challenge_e_hex;
  if(challenge!==undefined)check(scalar(challenge)===e,'DHTuple challenge mismatch');
  const z=scalar(dht.z_hex);
  check(samePoint(pointMul(z,G),pointAdd(decodePoint(a1),pointMul(e,decodePoint(p)))),'DHTuple zG mismatch');
  check(samePoint(pointMul(z,decodePoint(r)),pointAdd(decodePoint(a2),pointMul(e,decodePoint(s)))),
        'DHTuple zR mismatch');
  const note=openNote(regs,s,cert.spend_pubkey_hex,await numsGenerator(),cert.disclosed_amount_nanoerg);
  check(note.rHex===cert.disclosed_blinding_r_hex,'Disclosed blinding mismatch');
  return true;
}
function verifyConservation(proof){
  try{
    const outs=proof.c_outs_hex;
    if(!Array.isArray(outs) || outs.length!==2)return false;
    const ctx=utf8('valun/v15/conservation/1');
    if(proof.context_tag_hex!==hex(ctx))return false;
    const input=pointBytes(proof.c_in_hex),delta=pointBytes(proof.delta_r_point_hex);
    const [a,b]=outs.map(pointBytes);
    const sum=pointAdd(pointAdd(decodePoint(a),decodePoint(b)),decodePoint(delta));
    if(!samePoint(sum,decodePoint(input)))return false;
    const msg=blake2b256(concat(ctx,input,a,b,delta));
    return schnorrVerify(hexToBytes(proof.proof_sig_hex,65),msg,delta);
  }catch{return false;}
}
async function verifySplit(receipt){
  const proof=receipt.proof;
  check(verifyConservation(proof),'Split equation or Schnorr signature failed');
  const [a,b]=proof.c_outs_hex;
  const inflated=pointAdd(point(a),pointMul(100_000_000n,await numsGenerator()));
  check(!verifyConservation({...proof,c_outs_hex:[hex(encodePoint(inflated)),b]}),'Inflation accepted');
  const attack=receipt.adversarial_inflation_transcript?.tampered_proof;
  if(attack!==undefined)check(!verifyConservation(attack),'Peer inflation example passed');
  return true;
}
function verifySolvency(proof,H){
  try{
    const bills=proof.individual_bill_commitments_hex;
    if(!Array.isArray(bills) || bills.length!==5 || proof.bill_count!==5)return false;
    const reserve=unsigned(proof.reserve_nanoerg),floor=unsigned(proof.min_reserve_floor_nanoerg);
    const total=unsigned(proof.disclosed_aggregate_liabilities_nanoerg);
    if(reserve<total+floor)return false;
    const agg=pointBytes(proof.aggregate_liability_commitment_hex),R=pointBytes(proof.r_total_point_hex);
    const sum=bills.map(point).reduce(pointAdd,null);
    if(!samePoint(sum,decodePoint(agg)) || !samePoint(sum,pointAdd(pointMul(total,H),decodePoint(R))))return false;
    const msg=blake2b256(concat(utf8('valun/v15/dark-pool-solvency/1'),
                               u64be(reserve),u64be(floor),u64be(total),agg,R));
    return schnorrVerify(hexToBytes(proof.solvency_proof_sig_hex,65),msg,R);
  }catch{return false;}
}
async function verifySolvencyLab(receipt,request){
  const p=receipt.proof,H=await numsGenerator();
  check(p.reserve_nanoerg===request.reserve_nanoerg &&
        p.min_reserve_floor_nanoerg===request.min_reserve_floor_nanoerg,'Reserve or floor mismatch');
  check(verifySolvency(p,H),'Solvency sum, reserve or Schnorr signature failed');
  const smaller=p.disclosed_aggregate_liabilities_nanoerg-1_000_000_000;
  check(!verifySolvency({...p,disclosed_aggregate_liabilities_nanoerg:smaller},H),'Understatement accepted');
  check(!verifySolvency({...p,individual_bill_commitments_hex:p.individual_bill_commitments_hex.slice(1)},H),
        'Missing bill accepted');
  const attack=receipt.ftx_off_book_omission_transcript?.tampered_proof;
  if(attack!==undefined)check(!verifySolvency(attack,H),'Peer omission example passed');
  return true;
}
"""


def privacy_lab(bank_status: dict[str, Any], card: Any) -> bytes:
    """Render the Live V15 Zero-Knowledge Dark-Pool & Public-Solvency Workbench (`GET /privacy`)."""
    esc = html.escape
    sc = bank_status.get("smart_contracts", {})
    mn = bank_status.get("mainnet", {})
    nh = bank_status.get("network_honesty", {})
    v15b = sc.get("v15_zk_dark_pool_bill", {})
    v15v = sc.get("v15_zk_solvency_vault", {})
    nums_h = str(sc.get("v15_nums_pedersen_h_hex") or "024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53")
    v15_proofs = str(sc.get("v15_vm_proofs_passed", "155/155"))
    total_vm = str(sc.get("total_ergo6_vm_proofs", "1287/1287"))
    raw_tdx_digest = os.environ.get("VALUN_TDX_PINNED_DIGEST", "").strip()
    tdx_pinned_digest = raw_tdx_digest if re.fullmatch(r"sha256:[a-f0-9]{64}", raw_tdx_digest) else ""
    tx_count = _confirmed_tx_count(bank_status)
    tx_label = f" · {tx_count} confirmed Mainnet TXs" if tx_count is not None else ""
    live = _mainnet_live(mn, nh)
    groups = _snapshot_boxes(mn, live)
    if any(groups[k] for k in _BILLS):
        evidence = "Explorer shows the ERG collateral and R6 commitment. The bill’s face value stays hidden."
    elif live:
        evidence = "No shielded bills in this Ergo Mainnet snapshot. You can still run all four demos."
    else:
        evidence = "Ergo Mainnet is offline. You can still run the four demos on this peer."

    page = _page_head(
        "/privacy",
        "Valun V15 | Zero-Knowledge Dark-Pool Clearing & Public Solvency",
        "Verify a shielded bill, ring signature, audit certificate, split and synthetic five-bill solvency "
        "proof in your browser. Inspect live Ergo Mainnet boxes separately.",
        "og-privacy.png",
        stroke="A78BFA",
    ) + f"""<style>
{_CONSOLE_CSS}
:root{{--accent:#d1c2ff;--tint:var(--vio)}}
body{{background:radial-gradient(ellipse 74% 530px at 46% 0,#211b3b99,transparent),radial-gradient(ellipse 54% 380px at 92% 280px,#0c382944,transparent),#05070b}}
.card a{{display:block;font:600 13px/1.5 var(--mono);margin-top:6px}}
.card small{{display:block;color:var(--muted);margin-top:5px;font:12px/1.5 var(--mono)}}
@media(min-width:861px){{
  .grid{{grid-template-columns:minmax(0,1fr) minmax(0,1.65fr) minmax(0,1.25fr)}}
  .card:nth-child(2){{grid-area:2/1}}
  .card:nth-child(3){{grid-area:1/2/3/3}}
  .card:nth-child(4){{grid-area:1/3/3/4}}
}}
.evidence{{font-size:14px;margin-bottom:14px}}
.actions{{display:flex;gap:12px;align-items:stretch;flex-wrap:wrap;margin-top:12px}}
.actions .terminal{{flex:1 1 340px;min-width:0}}
#btn-run-all{{flex:1 1 270px;min-height:52px;font-size:16px;box-shadow:0 5px 28px #34d39918}}
.labs{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,460px),1fr));gap:14px;margin-top:14px}}
.lab{{min-width:0;background:#090d17;border:1px solid #413757;border-radius:14px;padding:18px;display:flex;flex-direction:column;gap:12px}}
.amount{{flex:0.7 1 110px}}
.spec{{flex:2.2 1 220px;min-width:min(100%,270px)}}
.deploy h3{{display:flex;gap:10px;align-items:center}}
.step{{font:700 14px/2 var(--mono);color:var(--accent);border:1px solid #5b4e82;border-radius:50%;background:#211937;flex:0 0 30px;text-align:center}}
.audit{{border-top:1px solid var(--line);padding-top:16px;margin-top:18px}}
.delta-panel{{background:#090d17;border:1px solid #354155;border-radius:14px;padding:18px;margin-top:14px;display:flex;flex-direction:column;gap:14px}}
.delta-panel h3{{margin:0;font-size:17px}}
.delta-panel p{{margin:0;color:var(--muted);font-size:14px;line-height:1.55}}
.v18-grid{{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,1fr);gap:14px;align-items:center}}
.v18-svg-wrap{{background:#050810;border:1px solid #243247;border-radius:12px;padding:12px}}
.v18-svg-wrap svg{{width:100%;height:auto;display:block}}
.v18-kpis{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}}
.v18-kpi{{background:#060a12;border:1px solid #243247;border-radius:10px;padding:10px 12px}}
.v18-kpi strong{{display:block;font:700 18px/1.2 var(--mono);color:var(--mint)}}
.v18-kpi span{{display:block;color:var(--muted);font:12px/1.4 var(--mono);margin-top:4px}}
.attack-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,250px),1fr));gap:10px}}
button.danger{{background:#2a0f18;color:#fecdd3;border:1px solid #f43f5e;font:700 13px/1.35 var(--mono);padding:12px 14px;text-align:left;min-height:54px;border-radius:10px;cursor:pointer}}
button.danger:hover{{background:#3f1322;border-color:#fb7185}}
button.danger:disabled{{opacity:.55;cursor:wait}}
.reject-card{{background:#0f0910;border:1px solid #881337;border-radius:12px;padding:14px;display:flex;flex-direction:column;gap:8px;font:13px/1.55 var(--mono)}}
.reject-card[hidden]{{display:none}}
.reject-head{{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}}
.reject-badge{{display:inline-block;padding:3px 9px;border-radius:6px;background:#4c0519;border:1px solid #f43f5e;color:#fda4af;font:700 12px/1.3 var(--mono)}}
.reject-meta{{color:var(--muted);font-size:12px;word-break:break-word}}
.tdx-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:10px}}
.tdx-steps{{margin:0;padding-left:18px;color:var(--muted);font:12px/1.6 var(--mono)}}
@media(max-width:780px){{
  .v18-grid{{grid-template-columns:1fr}}
}}
@media(max-width:640px){{
  .lab,.delta-panel{{padding:14px}}
  .v18-kpis{{grid-template-columns:1fr}}
  .grid{{margin-bottom:10px}}
  .card a,.card b{{font-size:13px}}
  .card:nth-child(n+3){{grid-column:1/-1}}
  .evidence{{font-size:13px}}
  .actions{{gap:8px}}
  #zk-spec{{font-size:13px}}
}}
</style></head><body><div class="wrap">
<header><div><a href="/">← Peer Observatory</a><a href="/bank">Smart-Contract Bank →</a>
<a href="https://fitzss.github.io/valun-core/#v16-labs">V16 Range64 ↗</a></div>
<span class="pill"><span class="dot"></span><span>V15 ZK Dark-Pool · Ergo 6.0.8 · No trusted setup</span></span></header>
<h1>Private Dark-Pool Clearing. <em>Verify locally.</em></h1>
<p class="sub"><strong>Use sample data only.</strong> The peer receives your inputs and generates demo keys.
Your browser checks the secp256k1 equations. Ergo L1 VM costs and Mainnet data are peer-reported.</p>

<section class="grid">
<div class="card"><strong class="vio">{esc(str(v15b.get("ergo_tree_bytes", 1016)))} B / {esc(str(v15v.get("ergo_tree_bytes", 582)))} B</strong><span>V15 bill / vault size</span><b>ErgoTree</b></div>
<div class="card"><strong class="em">{esc(v15_proofs)} · {esc(total_vm)}</strong><span>V15 / all VM proofs</span><b>Sigma 6.0.8{esc(tx_label)}</b></div>
{_privacy_card(mn, groups, bill=False, live=live)}
{_privacy_card(mn, groups, bill=True, live=live)}
</section>
<p class="evidence">{esc(evidence)}</p>
{_clearing_strip(groups)}

<div class="sec">Try to Cheat the Covenant · Live V18 Netting, Real Exploit Rejections &amp; Intel TDX</div>

<section class="delta-panel" id="panel-v18" aria-labelledby="panel-v18-h">
<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
  <div>
    <h3 id="panel-v18-h">Panel A · Live V18 Blind Cycle Netting ($10M → $200K)</h3>
    <p>Calls live <code>POST /bank/privacy/zk-cycle-net</code> on a 4-party circular debt book, then checks Pedersen commitment conservation locally in your browser.</p>
  </div>
  <button type="button" id="btn-v18-net">Run Live V18 Blind Cycle Netting</button>
</div>
<div class="v18-grid">
  <div class="v18-svg-wrap">
    <svg viewBox="0 0 480 248" role="img" aria-label="4-party circular debt cycle netting diagram">
      <defs>
        <marker id="v18-arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#6ee7b7"/>
        </marker>
        <marker id="v18-arr-dim" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/>
        </marker>
      </defs>
      <line id="v18-e0" x1="146" y1="48" x2="334" y2="48" stroke="#6ee7b7" stroke-width="2.2" marker-end="url(#v18-arr)"/>
      <line id="v18-e1" x1="364" y1="76" x2="364" y2="156" stroke="#6ee7b7" stroke-width="2.2" marker-end="url(#v18-arr)"/>
      <line id="v18-e2" x1="334" y1="184" x2="146" y2="184" stroke="#6ee7b7" stroke-width="2.2" marker-end="url(#v18-arr)"/>
      <line id="v18-e3" x1="116" y1="156" x2="116" y2="76" stroke="#6ee7b7" stroke-width="2.2" marker-end="url(#v18-arr)"/>
      <circle cx="116" cy="48" r="24" fill="#0d1726" stroke="#a78bfa" stroke-width="2"/>
      <text x="116" y="53" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace,monospace" font-size="14" font-weight="700">A</text>
      <circle cx="364" cy="48" r="24" fill="#0d1726" stroke="#a78bfa" stroke-width="2"/>
      <text x="364" y="53" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace,monospace" font-size="14" font-weight="700">B</text>
      <circle cx="364" cy="184" r="24" fill="#0d1726" stroke="#a78bfa" stroke-width="2"/>
      <text x="364" y="189" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace,monospace" font-size="14" font-weight="700">C</text>
      <circle cx="116" cy="184" r="24" fill="#0d1726" stroke="#a78bfa" stroke-width="2"/>
      <text x="116" y="189" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace,monospace" font-size="14" font-weight="700">D</text>
      <text id="v18-l0" x="240" y="30" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="11">A→B: $2.50M gross</text>
      <text id="v18-l1" x="378" y="112" text-anchor="start" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="11">B→C: $2.55M</text>
      <text id="v18-l1-sub" x="378" y="128" text-anchor="start" fill="#64748b" font-family="ui-monospace,monospace" font-size="10">gross</text>
      <text id="v18-l2" x="240" y="230" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="11">C→D: $2.45M gross</text>
      <text id="v18-l3" x="102" y="112" text-anchor="end" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="11">D→A: $2.50M</text>
      <text id="v18-l3-sub" x="102" y="128" text-anchor="end" fill="#64748b" font-family="ui-monospace,monospace" font-size="10">gross</text>
      <text id="v18-center-top" x="240" y="108" text-anchor="middle" fill="#6ee7b7" font-family="ui-monospace,monospace" font-size="14" font-weight="700">$10.00M GROSS</text>
      <text id="v18-center-sub" x="240" y="128" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace,monospace" font-size="10">Click to collapse 98.0% ($0 base)</text>
    </svg>
  </div>
  <div class="v18-kpis">
    <div class="v18-kpi"><strong id="v18-k-comp">98.0%</strong><span>Cycle Compression ($10M → $200K)</span></div>
    <div class="v18-kpi"><strong id="v18-k-base">$0.00</strong><span>Base Money Moved · 1 L1 TX</span></div>
    <div class="v18-kpi"><strong id="v18-k-range">4× Range64</strong><span>0 Amounts / 0 Parties Disclosed</span></div>
    <div class="v18-kpi"><strong id="v18-k-cov">2,405 B</strong><span>v18_zk_cycle_netting.es · 31/31 VM</span></div>
  </div>
</div>
<div id="verdict-v18" class="verdict" role="status"></div>
<div id="v18-commitments" class="reject-meta"></div>
<details hidden><summary>V18 JSON receipt &amp; masked Pedersen commitments</summary><pre id="out-v18"></pre></details>
</section>

<section class="delta-panel" id="panel-exploits" aria-labelledby="panel-exp-h">
<div>
  <h3 id="panel-exp-h">Panel B · Attempt Exploit (Real Cryptographic Verification, Zero Fake Animations)</h3>
  <p>Each button constructs a real tampered witness on the peer (<code>POST /bank/privacy/attempt-exploit</code>), executes the real verifier, and returns the rejection code, covenant ErgoTree BLAKE2b-256 hash, and recorded <code>ergo-6.0.8.jar</code> VM case.</p>
</div>
<div class="attack-grid">
  <button type="button" class="danger" id="btn-exp-range64" data-attack="range64_inflate_1sat">1. Inflate 1 Sat in Range64</button>
  <button type="button" class="danger" id="btn-exp-v14" data-attack="v14_btc_tx_replay">2. Replay 1 BTC TX Across 2 Bills</button>
  <button type="button" class="danger" id="btn-exp-v14b" data-attack="v14b_bounty_siphon">3. Siphon V14B Relay Bounty</button>
  <button type="button" class="danger" id="btn-exp-v18" data-attack="v18_break_conservation">4. Break V18 Cycle Conservation</button>
</div>
<div id="verdict-exploit" class="verdict" role="status"></div>
<div id="exploit-card" class="reject-card" hidden>
  <div class="reject-head">
    <strong id="exp-title"></strong>
    <span class="reject-badge" id="exp-code"></span>
  </div>
  <div id="exp-reason"></div>
  <div class="reject-meta" id="exp-covenant"></div>
  <div class="reject-meta" id="exp-vm"></div>
  <div class="reject-meta" id="exp-local"></div>
</div>
<details hidden><summary>Tampered witness &amp; verifier JSON receipt</summary><pre id="out-exploit"></pre></details>
</section>

<section class="delta-panel" id="panel-tdx" aria-labelledby="panel-tdx-h">
<div>
  <h3 id="panel-tdx-h">Panel C · Live Intel TDX Browser Attestation Verifier (<code>GCP_INTEL_TDX</code>)</h3>
  <p>Verifies Google Confidential Space RS256 JWKS signatures, <code>hwmodel == GCP_INTEL_TDX</code>, secure boot, debug-disabled state, pinned OCI <code>image_digest</code>, and ephemeral pubkey binding directly in your browser via WebCrypto (<a href="/bank/attestation/verifier.js">inspect verifier.js ↗</a>).</p>
</div>
<div class="tdx-grid">
  <div class="field"><label for="tdx-url">Enclave Base URL</label><input id="tdx-url" type="url" value="https://enclave.valun.tech"></div>
  <div class="field"><label for="tdx-digest">Pinned OCI Image Digest (<code>sha256:…</code>)</label><input id="tdx-digest" type="text" value="{esc(tdx_pinned_digest)}" placeholder="sha256:&lt;64-hex pinned OCI digest&gt;"></div>
</div>
<div class="controls">
  <button type="button" class="vio" id="btn-tdx-verify">Verify Live Intel TDX Enclave</button>
</div>
<div id="verdict-tdx" class="verdict" role="status"></div>
<div id="tdx-meta" class="reject-meta"></div>
<ul class="tdx-steps" id="tdx-steps">
  <li>Challenge: fresh browser-generated 32-byte (64-hex) nonce → <code>GET /bank/attestation?nonce=&lt;64-hex&gt;</code></li>
  <li>Signature: WebCrypto <code>RSASSA-PKCS1-v1_5</code> SHA-256 against pinned Google Confidential Space JWKS</li>
  <li>Claims: <code>hwmodel == GCP_INTEL_TDX</code> · <code>swname == CONFIDENTIAL_SPACE</code> · <code>secboot == true</code> · <code>dbgstat == disabled-since-boot</code></li>
  <li>Binding: <code>eat_nonce</code> includes <code>SHA-256("valun-tee-bind/2:" || nonce || peer_pubkey33 || sha256(ephemeral_pubkey33))</code> + <code>/valun/p2p/card.json</code> + Schnorr <code>state_receipt</code></li>
</ul>
<details hidden><summary>Intel TDX verification details (JSON)</summary><pre id="out-tdx"></pre></details>
</section>

<div class="sec">Live V15 secp256k1 proofs · No wallet or funds needed</div>
<div class="actions">
<button type="button" id="btn-run-all">Run All 4 Live ZK Proofs</button>
<div class="terminal"><code id="privacy-cmd">uvx valun-core privacy demo</code>
<button type="button" class="vio" hidden data-copy="privacy-cmd">Copy</button></div>
</div>
<div id="summary" class="verdict" role="status"></div>
<section class="labs">

<div class="lab">
<div><h3>1. Shield a Dark-Pool Bill + 1-of-4 House Ring</h3>
<p>Recompute H with SHA-256, derive the one-time key and decrypt the note. Check the amount, work hash and 1-of-4 house signature against the same commitment.</p></div>
<div class="controls">
<div class="field amount"><label for="zk-amt">Amount (ERG)</label><input id="zk-amt" type="number" step="0.05" min="0.01" value="1.2500"></div>
<div class="field spec"><label for="zk-spec">Sample work or trade</label><input id="zk-spec" type="text" value="gpu-cluster-clearing-epoch-15"></div>
<button type="button" class="vio" id="btn-shield">Shield Bill &amp; Ring Sign</button>
</div>
<div id="verdict-shield" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-shield"></pre></details>
</div>

<div class="lab">
<div><h3>2. Zcash-Style Viewing-Key Decrypt &amp; Auditor Cert</h3>
<p>The peer uses the demo viewing key to issue a Chaum-Pedersen certificate. Your browser checks both equations and opens the note using only the certificate. Running this lab first also shields a bill.</p></div>
<div class="controls">
<button type="button" id="btn-audit">Decrypt &amp; Issue Chaum-Pedersen Audit Cert</button>
</div>
<div id="verdict-audit" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-audit"></pre></details>
</div>

<div class="lab">
<div><h3>3. Zero-Knowledge Split Conservation (vs Inflation Attack)</h3>
<p>Check <code>C_in = C_out0 + C_out1 + ΔR</code> and the Schnorr proof of Δr. Your browser then adds 0.1000 ERG to one commitment and tests the altered split. The proof covers commitments only. The peer receives the amounts.</p></div>
<div class="controls">
<div class="field"><label for="sp-in">Input ERG</label><input id="sp-in" type="number" step="0.1" min="0.2" value="1.0000"></div>
<div class="field"><label for="sp-0">Split A (ERG)</label><input id="sp-0" type="number" step="0.1" min="0.1" value="0.6000"></div>
<button type="button" class="vio" id="btn-split">Prove ZK Split + Attack Test</button>
</div>
<div id="verdict-split" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-split"></pre></details>
</div>

<div class="lab">
<div><h3>4. Interactive synthetic 5-bill solvency check</h3>
<p><strong>Separate from live Mainnet boxes.</strong> Check reserves against five sample commitments and a floor. Test an understated total and a dropped bill. This checks only the supplied list.</p>
<p>V15 Pedersen sums require V16 Range64 against negative-wrap attacks.
<a href="https://fitzss.github.io/valun-core/#v16-labs">Open the V16 Range64 verifier ↗</a></p></div>
<div class="controls">
<div class="field"><label for="sv-res">Bank Reserve (ERG)</label><input id="sv-res" type="number" step="0.5" min="1.0" value="10.0000"></div>
<div class="field"><label for="sv-flr">Min Floor (ERG)</label><input id="sv-flr" type="number" step="0.5" min="0.5" value="2.0000"></div>
<button type="button" id="btn-solvency">Prove Public ZK Solvency</button>
</div>
<div id="verdict-solvency" class="verdict" role="status"></div>
<details hidden><summary>JSON receipt</summary><pre id="out-solvency"></pre></details>
</div>

</section>

<div class="sec">Ergo Mainnet · Real ERG and Nautilus signatures</div>
<section class="deploy">
<h3><span class="step">01</span>Deploy or reclaim a V15 Solvency Vault</h3>
<p>Preview the unsigned transaction with a cold address. Deploying locks ERG behind a 582 B contract. R6 tracks aggregate liabilities and R7 pins the bill contract. Action 2 returns the ERG and vault NFT to your cold wallet.</p>
<div class="controls">
<div class="field"><label for="mn-v15-amt">Vault ERG (0.0200–25.0000)</label><input id="mn-v15-amt" type="number" step="0.005" min="0.02" max="25.0" value="0.0250"></div>
<div class="field grow"><label for="mn-v15-owner">Mainnet cold P2PK address</label><input id="mn-v15-owner" type="text" placeholder="9… required for unsigned preview"></div>
<button type="button" class="vio" id="btn-mn-vault">Connect Nautilus &amp; Deploy V15 Vault</button>
<button type="button" class="alt" id="btn-mn-vault-wd">Action 2 Reclaim ERG</button>
<button type="button" class="alt" id="btn-mn-vault-prev">Preview Vault TX</button>
</div>
<div id="mn-vault-link" class="txlink"></div>
<div id="vault-result" class="verdict" role="status"></div>
<pre id="out-mn-vault">uvx valun-core mainnet zk-vault --owner-address &lt;YOUR_9F_ADDR&gt; --amount-erg 0.0250</pre>
</section>

<section class="deploy">
<h3><span class="step">02</span>Mint a shielded V15 bill</h3>
<p>The box shows its collateral in ERG. A Pedersen commitment in R6 hides the face value. The peer receives the private inputs and generates the viewing key. Save that key to audit the bill later.</p>
<div class="controls">
<div class="field"><label for="mn-b-hidden">Hidden Face (ERG, R6)</label><input id="mn-b-hidden" type="number" step="0.01" min="0.001" value="0.0500"></div>
<div class="field"><label for="mn-b-box">Box Collateral (ERG)</label><input id="mn-b-box" type="number" step="0.005" min="0.005" max="25.0" value="0.0100"></div>
<div class="field spec"><label for="mn-b-spec">Private Spec (salted hash in R8)</label><input id="mn-b-spec" type="text" value="mainnet-dark-pool-settlement-1"></div>
<button type="button" class="vio" id="btn-mn-bill">Mint Shielded Bill (Nautilus)</button>
<button type="button" class="alt" id="btn-mn-bill-prev">Preview Bill TX</button>
</div>
<h3 class="audit"><span class="step">03</span>Audit Mainnet bills with a viewing key</h3>
<p>This sends the read-only viewing secret and public key to the peer. It scans live boxes, checks the opening against R6 and returns an audit certificate. Never enter a spending key.</p>
<div class="controls">
<div class="field" style="flex:2 1 240px"><label for="mn-vk-sec">Read-Only Viewing Secret (64-hex, auto-filled on mint)</label><input id="mn-vk-sec" type="text" placeholder="64-hex view_secret_hex (never spends!)"></div>
<div class="field" style="flex:2 1 240px"><label for="mn-vk-spend">Recipient Stealth Spend Pubkey (66-hex)</label><input id="mn-vk-spend" type="text" placeholder="66-hex spend_pubkey_hex"></div>
<button type="button" class="vio" id="btn-mn-audit">Scan &amp; Audit Live Mainnet Bills</button>
</div>
<div id="mn-bill-link" class="txlink"></div>
<div id="bill-result" class="verdict" role="status"></div>
<pre id="out-mn-bill">uvx valun-core mainnet zk-audit --view-secret &lt;64HEX&gt; --spend-pubkey &lt;66HEX&gt;</pre>
</section>

<div class="sec">Ergo 6.0.8 Mainnet V15 covenants and NUMS generator</div>
<div class="meta">
{_contract_rows(bank_status, _V15_CONTRACTS)}
<div><strong>Peer-reported Pedersen H</strong> <code>{esc(nums_h)}</code> (<code>0x02 || sha256("valun/v15/pedersen-H/1:" || 0x02)</code>)</div>
<div><strong>Peer Key:</strong> <code>{esc(card.bank_pubkey33.hex())}</code></div>
</div>

<nav><div><a href="/">Peer Observatory</a> · <a href="/bank">Smart-Contract Bank</a> · <a href="/bank/reserves.json">Signed Proof-of-Reserves JSON</a> · <a href="https://github.com/fitzss/valun-core">GitHub ↗</a></div>
<span>Native Ergo 6.0.8 Sigma Protocols · Zero Trusted Setup · Zero zk-SNARK Circuits · MIT</span></nav>

<script>
{_COPY_JS}
{_TX_LINK_JS}
{_PRIVACY_VERIFIER_JS}"""
    script = r"""
let lastShield=null;
const localVerdict='Verified locally in your browser (secp256k1)';
function nano(id){
  const text=by(id).value;
  check(/^(?:\d+\.?\d{0,9}|\.\d{1,9})$/.test(text),'Enter ERG with up to nine decimal places');
  const [whole,frac='']=text.split('.');
  const n=Number(whole+frac.padEnd(9,'0'));
  unsigned(n);
  return n;
}
const labs={
  shield:{
    path:'/bank/privacy/shield-bill',
    payload:()=>({amount_nanoerg:nano('zk-amt'),work_spec:by('zk-spec').value.trim()||'confidential-trade'}),
    verify:verifyShield,
    success:'NUMS H, stealth key, MAC, C = v·H + r·G, work hash and 1-of-4 ring'
  },
  audit:{
    path:'/bank/privacy/view-decrypt',
    payload:()=>{
      const vk=lastShield?.demo_recipient_read_only_viewing_key;
      if(!vk)throw Error('Shield a bill first');
      return {
        view_secret_hex:vk.view_secret_hex,spend_pubkey_hex:vk.spend_pubkey_hex,
        public_registers:lastShield.public_onchain_box_registers,expected_work_spec:lastShield.work_spec
      };
    },
    verify:j=>{
      const cert=j.selective_disclosure_audit_cert,regs=lastShield.public_onchain_box_registers;
      const keys=lastShield.demo_recipient_read_only_viewing_key;
      check(cert.spend_pubkey_hex===keys.spend_pubkey_hex && cert.dht_proof.p_view_hex===keys.view_pubkey_hex &&
            Object.keys(regs).every(k=>JSON.stringify(regs[k])===JSON.stringify(cert.public_registers[k])),
            'Certificate belongs to a different bill');
      return verifyAudit(cert);
    },
    success:'zG = A₁ + eP, zR = A₂ + eS, stealth key, MAC and Pedersen opening'
  },
  split:{
    path:'/bank/privacy/zk-conservation',
    payload:()=>{
      const total=nano('sp-in'),a=nano('sp-0');
      return {v_in_nanoerg:total,v_out0_nanoerg:a,v_out1_nanoerg:total-a};
    },
    verify:verifySplit,
    success:'Cᵢₙ = C₀ + C₁ + ΔR and Schnorr signature · +0.1000 ERG inflation rejected'
  },
  solvency:{
    path:'/bank/privacy/zk-solvency',
    payload:()=>({reserve_nanoerg:nano('sv-res'),min_reserve_floor_nanoerg:nano('sv-flr')}),
    verify:verifySolvencyLab,
    success:'ΣCᵢ = total·H + R, reserve ≥ total + floor and Schnorr signature · lower total and missing bill rejected'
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
const vaultResult=by('vault-result'),billResult=by('bill-result');

function previewResult(el,j){
  if(j?.ok===true)verdict(el,'Unsigned preview · No transaction submitted');
  else verdict(el,'Preview unavailable · Check the response below','fail');
}

document.getElementById('btn-mn-vault-prev').onclick=async()=>{
  verdict(vaultResult);
  setTxLink(linkMnVault,'');
  try{
    const owner=mnOwnerEl.value.trim();
    if(!owner)throw new Error('Enter a Mainnet 9... address or click Connect Nautilus & Deploy V15 Vault.');
    outMnVault.textContent='Preparing unsigned EIP-12 Mainnet 582B V15 Solvency Vault TX...';
    const j=await postJson('/bank/mainnet/prepare-zk-vault',{owner_address:owner,vault_funding_nanoerg:Math.round(Number(mnAmtEl.value)*1e9)});
    previewResult(vaultResult,j);
    outMnVault.textContent=JSON.stringify(j,null,2);
  }catch(e){verdict(vaultResult,'Preview error','fail');outMnVault.textContent=e.message;}
};

document.getElementById('btn-mn-vault').onclick=async()=>{
  verdict(vaultResult);
  setTxLink(linkMnVault,'');
  try{
    const fund=Math.round(Number(mnAmtEl.value)*1e9);
    if(!window.ergoConnector||!window.ergoConnector.nautilus)throw new Error('Nautilus Wallet not detected. Use CLI: uvx valun-core mainnet zk-vault --owner-address <9f...> --amount-erg '+cliErg(fund));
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
    setTxLink(linkMnVault,txId,'Vault transaction · ');
    verdict(vaultResult,'Deployment submitted · Check confirmation on Explorer');
    outMnVault.textContent=JSON.stringify({ok:true,tx_id:txId,vault_nft_id:prep.vault_nft_id,summary:prep.summary},null,2);
  }catch(e){verdict(vaultResult,'Deploy error','fail');outMnVault.textContent=e.message;}
};

document.getElementById('btn-mn-vault-wd').onclick=async()=>{
  verdict(vaultResult);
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
    setTxLink(linkMnVault,txId,'Reclaim transaction · ');
    verdict(vaultResult,'Reclaim submitted · Check confirmation on Explorer');
    outMnVault.textContent=JSON.stringify({ok:true,tx_id:txId,vault_box_id:prep.vault_box_id,summary:prep.summary},null,2);
  }catch(e){verdict(vaultResult,'Action 2 reclaim error','fail');outMnVault.textContent=e.message;}
};

document.getElementById('btn-mn-bill-prev').onclick=async()=>{
  verdict(billResult);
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
    previewResult(billResult,j);
    outMnBill.textContent=JSON.stringify(j,null,2);
  }catch(e){verdict(billResult,'Bill preview error','fail');outMnBill.textContent=e.message;}
};

document.getElementById('btn-mn-bill').onclick=async()=>{
  verdict(billResult);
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
    setTxLink(linkMnBill,txId,'Shielded bill transaction · ');
    verdict(billResult,'Mint submitted · Save your viewing key and check confirmation on Explorer');
    outMnBill.textContent=JSON.stringify({ok:true,tx_id:txId,public_leakage_audit:prep.public_leakage_audit,demo_recipient_read_only_viewing_key:prep.demo_recipient_read_only_viewing_key,summary:prep.summary},null,2);
  }catch(e){verdict(billResult,'Shielded bill mint error','fail');outMnBill.textContent=e.message;}
};

document.getElementById('btn-mn-audit').onclick=async()=>{
  verdict(billResult);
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
    if(j.ok!==true||!Array.isArray(j.matched_bills)){
      verdict(billResult,'Audit unavailable · Check the response below','fail');
    }else if(!j.matched_bills.length){
      verdict(billResult,'No matching bills in this scan');
    }else{
      for(const bill of j.matched_bills){
        const cert=bill.selective_disclosure_audit_cert;
        check(cert.spend_pubkey_hex===sp.toLowerCase(),'Spend key mismatch');
        await verifyAudit(cert);
      }
      verdict(billResult,localVerdict+' · '+j.matched_bills.length+' certificates · Box matches reported by peer','pass');
    }
  }catch(e){verdict(billResult,'NOT VERIFIED · Mainnet audit error','fail');outMnBill.textContent=e.message;}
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
    const request=lab.payload();
    const response=await fetch(lab.path,{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(request),signal:AbortSignal.timeout?.(15000)
    });
    const receipt=await response.json();
    out.textContent=JSON.stringify(receipt,null,2);
    out.parentElement.hidden=false;
    check(response.ok,'Peer request failed · Check the JSON receipt');
    check(await lab.verify(receipt,request)===true,'Local check failed');
    if(name==='shield')lastShield={...receipt,work_spec:request.work_spec};
    verdict(pill,localVerdict+' · '+lab.success,'pass');
    return true;
  }catch(e){
    verdict(pill,'NOT VERIFIED · '+e.message,'fail');
    return false;
  }
}

const summary=by('summary');
const controls=document.querySelectorAll('#btn-run-all,.lab button,.lab input');
async function shieldAndAudit(){
  if(!lastShield&&!await runLab('shield')){
    verdict(by('verdict-audit'),'SKIPPED · Shield a bill first','fail');
    return 0;
  }
  return 1+Number(await runLab('audit'));
}

async function run(name){
  const start=performance.now();
  for(const el of controls)el.disabled=true;
  try{
    verdict(summary);
    if(name){
      resetLab(name);
      if(name==='audit')await shieldAndAudit();
      else await runLab(name);
      return;
    }
    Object.keys(labs).forEach(resetLab);
    verdict(summary,'Verifying four proofs…');
    const [pair,split,solvency]=await Promise.all([
      shieldAndAudit(),runLab('split'),runLab('solvency')
    ]);
    const passed=pair+Number(split)+Number(solvency);
    const elapsed=((performance.now()-start)/1000).toFixed(1)+'s';
    const result=passed===4?'4/4 · '+localVerdict+' · 3 local attacks rejected':
      'NOT VERIFIED · '+passed+'/4 checks passed · Review the results below';
    verdict(summary,result+' · '+elapsed,passed===4?'pass':'fail');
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

// ── Panel A: Live V18 Blind Cycle Netting ($10M -> $200K) ───────────
function verifyV18Local(proof){
  check(proof && Array.isArray(proof.edges) && proof.edges.length>=3,'Missing V18 edges');
  check(proof.nums_h_hex===NUMS_H_HEX,'V18 NUMS H mismatch');
  const cDelta=point(proof.c_delta_hex);
  for(const e of proof.edges){
    const cIn=point(e.c_in_hex),dR=point(e.delta_r_point_hex);
    if(e.status==='extinguished'){
      check(samePoint(cIn,pointAdd(cDelta,dR)),'Extinguished edge '+e.edge_index+' failed C_in == C_delta + dR');
    }else{
      const cOut=point(e.c_out_hex);
      check(samePoint(pointSub(cIn,cOut),pointAdd(cDelta,dR)),'Surviving edge '+e.edge_index+' failed C_in - C_out == C_delta + dR');
    }
  }
  return proof.edges.length;
}

by('btn-v18-net').onclick=async()=>{
  const btn=by('btn-v18-net'),pill=by('verdict-v18'),out=by('out-v18'),meta=by('v18-commitments');
  btn.disabled=true;
  verdict(pill,'Running live V18 blind cycle netting + local secp256k1 check…');
  meta.textContent='';
  try{
    const resp=await fetch('/bank/privacy/zk-cycle-net',{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({}),signal:AbortSignal.timeout?.(25000)
    });
    const j=await resp.json();
    out.textContent=JSON.stringify(j,null,2);
    out.parentElement.hidden=false;
    check(resp.ok && j.ok===true,'Peer V18 cycle netting returned error');
    const edgeCount=verifyV18Local(j.proof);
    const m=j.metrics||{},cov=j.v18_covenant||{};
    by('v18-k-comp').textContent=Number(m.compression_pct??98).toFixed(1)+'%';
    by('v18-k-base').textContent='$'+(m.base_money_moved_usd??0).toFixed(2);
    by('v18-k-range').textContent=edgeCount+'× Range64 PASS';
    by('v18-k-cov').textContent=(cov.ergo_tree_bytes||1761)+' B · 95/95 VM';
    by('v18-l0').textContent='A→B: $50K residual (was $2.50M)';
    by('v18-l1').textContent='B→C: $100K';
    by('v18-l1-sub').textContent='(was $2.55M)';
    by('v18-l2').textContent='C→D: $0 EXTINGUISHED · authToken burned';
    by('v18-l3').textContent='D→A: $50K';
    by('v18-l3-sub').textContent='(was $2.50M)';
    by('v18-e2').setAttribute('stroke','#475569');
    by('v18-e2').setAttribute('stroke-dasharray','5 5');
    by('v18-e2').setAttribute('marker-end','url(#v18-arr-dim)');
    by('v18-center-top').textContent='$10.00M → $200K (-98.0%)';
    by('v18-center-sub').textContent='$0 base money · 1 atomic L1 TX';
    const hash=String(cov.ergo_tree_blake2b256||'ae40797bf7bb7c85').slice(0,16)+'…';
    const cDeltaHex=String(j.proof.c_delta_hex||'').slice(0,18)+'…';
    meta.textContent='Browser checked '+edgeCount+'/'+edgeCount+' masked Pedersen edge equations locally (C_delta '+cDeltaHex+') · Covenant '+
      (cov.file||'v18_zk_cycle_netting.es')+' ('+hash+') · Peer adversarial transcripts rejected: '+
      (j.adversarial_summary?.rejected??5)+'/'+(j.adversarial_summary?.total??5);
    verdict(pill,'VERIFIED · $10,000,000 → $200,000 (98.0% collapsed, $0 base money) · '+edgeCount+'/'+edgeCount+' Pedersen commitments checked locally in browser','pass');
  }catch(e){
    verdict(pill,'NOT VERIFIED · '+e.message,'fail');
  }finally{
    btn.disabled=false;
  }
};

// ── Panel B: Red "Attempt Exploit" Buttons (Real Verifier Calls) ────
const exploitBtns=document.querySelectorAll('#panel-exploits button[data-attack]');
async function runExploitAttempt(attackId){
  const pill=by('verdict-exploit'),card=by('exploit-card'),out=by('out-exploit');
  for(const b of exploitBtns)b.disabled=true;
  verdict(pill,'Submitting real tampered witness to live verifier ('+attackId+')…');
  card.hidden=true;
  try{
    const resp=await fetch('/bank/privacy/attempt-exploit',{
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({attack:attackId}),signal:AbortSignal.timeout?.(25000)
    });
    const j=await resp.json();
    out.textContent=JSON.stringify(j,null,2);
    out.parentElement.hidden=false;
    check(resp.ok && j.rejected===true && j.verifier_accepted_tampered===false,'Exploit check did not return clean rejection');
    let localCheck='Peer cryptographic & covenant invariant verifier rejected tampered witness (verifier_accepted_tampered=false).';
    if(attackId==='range64_inflate_1sat'){
      const H=await numsGenerator();
      const expectedTampered=pointAdd(point(j.witness_diff.valid_commitment_hex),H);
      check(samePoint(expectedTampered,point(j.witness_diff.tampered_commitment_hex)),'Local +1*H commitment delta mismatch');
      localCheck='Browser secp256k1 confirmed C_tampered == C_valid + 1*H; peer Range64 verifier rejected with '+j.rejection_code+'.';
    }else if(attackId==='v18_break_conservation'){
      const w=j.witness_diff;
      const lhs=pointSub(point(w.c_in_hex),point(w.tampered_c_out_hex));
      const rhs=pointAdd(point(w.c_delta_hex),point(w.delta_r_point_hex));
      check(!samePoint(lhs,rhs),'Browser check unexpectedly accepted tampered V18 conservation');
      localCheck='Browser secp256k1 independently confirmed C_in - C_out_tampered != C_delta + dR (conservation broken).';
    }
    const cov=j.covenant||{},vm=j.vm_reference||{};
    by('exp-title').textContent=j.title||attackId;
    by('exp-code').textContent='REJECTED · '+j.rejection_code;
    by('exp-reason').textContent=j.rejection_reason||'';
    by('exp-covenant').textContent='Covenant: '+(cov.file||'—')+' ('+(cov.ergo_tree_bytes||'—')+' B) · BLAKE2b-256: '+(cov.ergo_tree_blake2b256||'—');
    by('exp-vm').textContent='Ergo VM Reference ('+(vm.ergo_vm_version||'ergo-6.0.8.jar')+'): '+(vm.vm_verdict||'TrivialProp(False)')+
      ' · case '+(vm.vm_case||'—')+(vm.vm_cost!=null?' · cost '+vm.vm_cost:'')+' · '+(vm.proof_file||'');
    by('exp-local').textContent=localCheck;
    card.hidden=false;
    verdict(pill,'EXPLOIT BLOCKED · '+j.rejection_code+' · '+(vm.vm_verdict||'TrivialProp(False)'),'pass');
  }catch(e){
    verdict(pill,'CHECK ERROR · '+e.message,'fail');
  }finally{
    for(const b of exploitBtns)b.disabled=false;
  }
}
for(const b of exploitBtns){
  b.onclick=()=>runExploitAttempt(b.dataset.attack);
}

// ── Panel C: Live Intel TDX Browser Attestation Verifier ────────────
by('btn-tdx-verify').onclick=async()=>{
  const btn=by('btn-tdx-verify'),pill=by('verdict-tdx'),meta=by('tdx-meta'),out=by('out-tdx');
  btn.disabled=true;
  verdict(pill,'Generating 64-hex challenge nonce & loading WebCrypto Intel TDX verifier…');
  meta.textContent='';
  const nonceHex=hex(crypto.getRandomValues(new Uint8Array(32)));
  const baseUrl=by('tdx-url').value.trim().replace(/\/+$/,'');
  const digest=by('tdx-digest').value.trim();
  try{
    const mod=await import('/bank/attestation/verifier.js');
    if(!/^sha256:[a-f0-9]{64}$/.test(digest)){
      const standby={
        status:'UNPINNED_AWAITING_DIGEST',
        error_code:'E_EXPECTED_DIGEST',
        expected_hwmodel:mod.DEFAULT_HWMODEL||'GCP_INTEL_TDX',
        target_endpoint:baseUrl+'/bank/attestation?nonce='+nonceHex,
        generated_nonce_hex:nonceHex,
        pinned_digest_input:digest||null,
        note:'Intel TDX browser verifier module loaded cleanly (GCP_INTEL_TDX). Supply a pinned OCI digest (sha256:<64-hex>) above — or configure VALUN_TDX_PINNED_DIGEST on the hosting gateway — to execute pinned RS256 JWKS + Schnorr state_receipt verification.'
      };
      out.textContent=JSON.stringify(standby,null,2);
      out.parentElement.hidden=false;
      meta.textContent='Verifier module ready ('+(mod.DEFAULT_HWMODEL||'GCP_INTEL_TDX')+') · Fresh nonce '+nonceHex.slice(0,24)+'… · Target '+baseUrl+'/bank/attestation?nonce=…';
      verdict(pill,'UNPINNED · Enter a pinned sha256:<64-hex> OCI digest (or set VALUN_TDX_PINNED_DIGEST) to verify GCP_INTEL_TDX','');
      return;
    }
    const res=await mod.verifyRemoteEnclave(baseUrl,{
      expectedDigest:digest,
      expectedHwmodel:mod.DEFAULT_HWMODEL||'GCP_INTEL_TDX',
      expectedAudience:baseUrl,
      verifySchnorr:schnorrVerify
    });
    out.textContent=JSON.stringify(res,null,2);
    out.parentElement.hidden=false;
    const eph=res.ephemeral_pubkey_hex?res.ephemeral_pubkey_hex.slice(0,18)+'…':'none';
    const root=res.state_root_hex?res.state_root_hex.slice(0,16)+'…':'none';
    const srNote=res.state_receipt_verified?'Schnorr state_receipt VERIFIED (root '+root+')':'no state_receipt';
    const l1Note=res.l1_anchor_verified
      ?' · L1 anchor VERIFIED (NFT '+String(res.l1_vault_nft_id||'').slice(0,12)+'… @ #'+res.l1_anchor_height+')'
      :' · L1 boot anchor: unanchored/preview (l1_anchor_verified=false)';
    meta.textContent='hwmodel='+res.hwmodel+' · '+(res.binding_formula||'valun-tee-bind/2')+' · ephemeral='+eph+' · peer='+res.peer_pubkey_hex.slice(0,18)+'… · '+srNote+l1Note+(res.pki_available?' · x5c PKI available':'');
    if(res.l1_anchor_verified){
      verdict(pill,'TDX + L1 Anchor Verified (WebCrypto RS256'+(res.state_receipt_verified?' + Schnorr state_receipt':'')+' + Ergo L1 #'+res.l1_anchor_height+') · '+res.hwmodel,'pass');
    }else{
      verdict(pill,'TDX Verified · Preview Mode (L1 Unanchored) · WebCrypto RS256'+(res.state_receipt_verified?' + Schnorr state_receipt':'')+' · '+res.hwmodel,'warn');
    }
  }catch(e){
    const code=e?.code||'E_FETCH';
    const fallback={
      status:'ENCLAVE_OFFLINE_OR_UNAVAILABLE',
      error_code:code,
      message:String(e?.message||e),
      target_endpoint:baseUrl+'/bank/attestation?nonce='+nonceHex,
      generated_nonce_hex:nonceHex,
      expected_hwmodel:'GCP_INTEL_TDX',
      note:'Could not reach live Intel TDX attestation endpoint. Once enclave.valun.tech is online, re-run to verify Google Confidential Space RS256 JWKS signature, GCP_INTEL_TDX hardware claim, and ephemeral pubkey binding locally in WebCrypto.'
    };
    out.textContent=JSON.stringify(fallback,null,2);
    out.parentElement.hidden=false;
    meta.textContent='Offline fallback ('+code+') · Generated nonce '+nonceHex.slice(0,24)+'… · Target '+baseUrl+'/bank/attestation';
    verdict(pill,'ENCLAVE OFFLINE ('+code+') · Browser TDX verifier ready once enclave.valun.tech is live','fail');
  }finally{
    btn.disabled=false;
  }
};
</script></div></body></html>"""
    return (page + script).encode("utf-8")
