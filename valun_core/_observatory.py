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
.card b{font-size:15px;margin-top:6px}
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
.verdict.fail{color:#fecaca;background:#351a24}
#summary,#quote-verdict{margin-top:12px;text-align:center;border:1px solid currentColor;padding:12px}
.txlink{margin-top:10px;font:600 13px/1.5 var(--mono)}
pre,.meta{margin:12px 0 0;padding:14px;border-radius:10px;background:#04070d;border:1px solid var(--line);color:#cbd5e1;font:12.5px/1.55 var(--mono)}
pre{overflow:auto;white-space:pre-wrap;max-height:380px}
.meta{line-height:1.85}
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
<p><a href="/bank">Ergo Mainnet<span id="tip"></span></a> · P2P underwriting peer <code id="peer">{esc(card.peer_id)}</code></p>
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
    const m=await read('/bank/mainnet');
    if(m.ok===true&&m.mainnet_rpc_live===true&&m.bank_hot_pubkey===by('key').textContent&&Number.isSafeInteger(m.mainnet_height)&&m.mainnet_height>0)
      tip=' · Live #'+m.mainnet_height.toLocaleString('en-US');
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

    return (head + body + script).encode("utf-8")


# Use the decoder's validity flags, just as the mainnet scanner does for its totals.
_BOX_TYPES = {
    "live_v15_solvency_vaults": ("valid_v15_vault", "V15 Solvency Vault"),
    "live_vaults": ("valid_v12_layout", "V12 Bank Vault"),
    "live_v15_dark_bills": ("valid_v15_bill", "V15 Shielded Bill"),
    "live_v14_btc_bills": ("valid_v14_btc_bill", "V14 BTC-SPV Bill"),
}


def _live_boxes(mn: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    flag, _ = _BOX_TYPES[kind]
    return [
        box for box in mn.get(kind) or []
        if isinstance(box, dict) and box.get(flag) is True
        and type(box.get("value_nanoerg")) is int and box["value_nanoerg"] > 0
    ]


def _count(n: int, noun: str) -> str:
    suffix = "es" if noun.endswith("x") else "s"
    return f"{n:,} {noun}" + ("" if n == 1 else suffix)


def _erg(nano: Any, digits: int = 4) -> str:
    """Keep every nanoERG, even for values smaller than the usual display precision."""
    if type(nano) is not int:
        return "—"
    whole, fraction = divmod(abs(nano), 1_000_000_000)
    tail = f"{fraction:09}".rstrip("0").ljust(digits, "0")
    return f"{'-' if nano < 0 else ''}{whole:,}.{tail} ERG"


def _explorer_link(box: dict[str, Any], label: str) -> str:
    # Build the destination ourselves. A snapshot's URL is not a trusted href.
    tx = str(box.get("tx_id") or "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", tx):
        return ""
    return (
        f'<a href="https://explorer.ergoplatform.com/en/transactions/{html.escape(tx)}" '
        f'target="_blank" rel="noopener noreferrer">{html.escape(label)} ↗</a>'
    )


def _box_card(kind: str, box: dict[str, Any]) -> str:
    esc = html.escape
    nft = box.get("vault_nft_id") or box.get("bank_vault_nft")
    prefix = ("NFT " if nft else "Box ") + str(nft or box.get("box_id") or "—")[:12]
    if box.get("invariants_ok") is False:
        detail = "Invariant alert"
    elif kind == "live_vaults":
        detail = "Breaker " + str(box.get("circuit_breaker_state") or "unknown")
    elif kind == "live_v15_solvency_vaults":
        detail = "Invariants OK" if box.get("invariants_ok") is True else "Checks unavailable"
    elif kind == "live_v15_dark_bills":
        detail = "R6 Pedersen · hidden face"
    else:
        sats = box.get("min_sats")
        detail = f"{sats:,} sats" if type(sats) is int else "BTC amount unavailable"
        if re.fullmatch(r"5120[0-9a-fA-F]{64}", str(box.get("expected_btc_spk_hex"))):
            detail += " · Taproot"
    link = _explorer_link(box, "Inspect on Ergo Explorer") or "<small>Transaction unavailable</small>"
    return (
        f'<article><h3>{esc(_BOX_TYPES[kind][1])}</h3>'
        f'<b>{esc(_erg(box["value_nanoerg"]))} locked</b><code>{esc(prefix)}…</code>'
        f'<span>{esc(detail)}</span>{link}</article>'
    )


# The RPC exposes creation_height (chosen by the builder), not the mined block.
# Inclusion receipts from contracts/ERGO_MAINNET_LIVE_PROOFS.json, which is not
# packaged in the Fly image. Only annotate a matching live transaction.
_V15_INCLUSION = {
    "eee4d96a76f5e057e77a3f8093610fcf8420dcf16d794b83267506b68cfc95a7": 1_937_802,
    "b2512524fcc7bb679c8d039d2ab11af16091775f147ccb80fa6ee6ab02d740d2": 1_937_802,
}


def _privacy_card(mn: dict[str, Any], kind: str, live: bool) -> str:
    esc = html.escape
    bill = kind == "live_v15_dark_bills"
    boxes = _live_boxes(mn, kind) if live else []
    count = _count(len(boxes), "Bill" if bill else "Vault") if live else "Offline"
    value = _erg(sum(b["value_nanoerg"] for b in boxes), 3) if live else "—"
    label = "Shielded · collateral" if bill else "Solvency · locked"
    color = "gold" if bill else "em"
    links = []
    for box in boxes:
        block = box.get("inclusion_height") or _V15_INCLUSION.get(str(box.get("tx_id")))
        where = f"Block #{block:,}" if type(block) is int and block > 0 else "Ergo Explorer"
        link = _explorer_link(box, "Inspect " + where)
        if link:
            links.append(link)
    more = ""
    if len(links) > 1:
        more = f'<details><summary>{len(links) - 1} more</summary>{"".join(links[1:])}</details>'
    return (
        f'<div class="card"><strong class="{color}">{esc(count)}</strong>'
        f'<span>{esc(label)}</span><b>{esc(value)}</b>{links[0] if links else ""}{more}</div>'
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
        "v14_btc_settled_real_bill": "V14 BTC-SPV Bill",
        **_V15_CONTRACTS,
        "v09_acceptance_vault": "V09 BillVault",
        "v03r_anti_omission_reserve": "V03R Reserve",
        "v03c_prepaid_channel": "V03C Channel",
    }
    total_vm = str(sc.get("total_ergo6_vm_proofs", "103/103"))
    total_adv = (
        int(sc.get("v12_adversarial_rejections", 5))
        + int(sc.get("v13_adversarial_rejections", 7))
        + int(sc.get("v14_adversarial_rejections", 7))
        + int(sc.get("v15_adversarial_rejections", 7))
        + int(sc.get("v16_adversarial_rejections", 11))
        + int(sc.get("v17_adversarial_rejections", 11))
    )

    mn_live = nh.get("mainnet_rpc_live", mn.get("mainnet_rpc_live")) is True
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
    boxes = [(kind, b) for kind in _BOX_TYPES for b in _live_boxes(mn, kind)] if mn_live else []
    locked = _erg(sum(b["value_nanoerg"] for _, b in boxes)) if mn_live else "—"
    count = _count(len(boxes), "Live Box") if mn_live else "Offline"
    strip = "".join(_box_card(kind, box) for kind, box in boxes)
    if not mn_live:
        strip = "<p>Ergo Mainnet is offline. Box balances and Explorer links are unavailable.</p>"
    elif not boxes:
        strip = "<p>No funded V12, V14 or V15 boxes in this snapshot.</p>"

    page = _page_head(
        "/bank",
        "Valun Mainnet Bank | Hal Finney 2010 Bitcoin-Settled Free Banking",
        f"Live Ergo Mainnet status and {total_vm} Ergo 6.0.8 Sigma VM proofs. V14 Bitcoin-SPV Real Bills "
        "tested on BTC #980,061 with a 0B proof and a gasless default claim for a 0.000 ERG agent. MIT.",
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
.boxes b,.boxes code,.boxes span{{font:14px/1.4 var(--mono)}}
.boxes b{{color:var(--gold);font-weight:700}}
.boxes code{{color:var(--muted)}}
.boxes span{{color:var(--em2);margin-bottom:5px}}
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
  .boxes article :is(b,span){{text-align:right;font-size:13px}}
  .boxes a{{grid-column:1/-1}}
  .boxes h3{{font-size:15px}}
  #run-quotes{{width:100%}}
}}
</style></head><body><div class="wrap">
<header><div><a href="/">← Peer Observatory</a><a href="/privacy">V15 ZK Dark-Pool Lab ↗</a></div>
<span class="pill"><span class="dot"></span><span>Ergo Mainnet {esc(height_txt)} · {esc(node_badge)} · Breaker {esc(cb_state)}</span></span></header>
<h1>Autonomous <em>Smart-Contract Bank.</em></h1>
<p class="sub"><strong>Hal Finney’s 2010 proposal for Bitcoin-backed free banking</strong> · {esc(live_label)}<br>
Negotiable bills can settle in native BTC (0 B SPV proof), and agents can claim default collateral with <strong>0.000 ERG</strong>. <strong>{esc(total_vm)} Ergo 6.0.8 Sigma VM proofs</strong> passed, rejecting {esc(str(total_adv))} exploits in consensus.</p>
<div class="quick">
<a href="#desks">Try Live Signed Quotes (No Wallet) ↓</a>
<a href="#boxes">Inspect Live Mainnet Boxes ↓</a>
<a href="/bank/reserves.json" target="_blank" rel="noopener">Signed Proof-of-Reserves ↗</a>
<a href="/bank/treasury" target="_blank" rel="noopener">Owner Treasury Audit ↗</a>
</div>
<div class="terminal"><code id="bank-cmd">uvx valun-core mainnet status --bank-url https://valun-peer.fly.dev</code>
<button type="button" hidden data-copy="bank-cmd">Copy</button></div>
<section class="grid">
<div class="card"><strong class="em">{esc(_erg(bs.get("reserve_equity")))}</strong><span>Reserve equity</span><span>{esc(str(bs.get("source", "local-bank-book")))}</span></div>
<div class="card"><strong class="gold">{esc(locked)}</strong><span>Live Mainnet Boxes (V12 · V14 · V15)</span><b>{esc(count)}</b></div>
<div class="card"><strong class="em">{esc(height_txt)}</strong><span>Mainnet consensus</span><span>{esc(node_badge)} · {esc(inv_txt)}</span></div>
<div class="card"><strong>{esc(str(ee.get("underwriting_reference_bps", "—")))} / {esc(str(ee.get("discount_liquidity_spread_bps", "—")))} / {esc(str(ee.get("clearing_toll_bps", "—")))} bps</strong><span>Underwrite · Discount · Clearing</span><span>{esc(str(ee.get("total_quotes_signed", "—")))} quotes</span></div>
</section>
<section id="boxes">
<h2 class="sec">Confirmed Ergo Mainnet boxes</h2>
<div class="boxes">{strip}</div>
</section>

<div class="sec">1. Mainnet vaults · Deploy or reclaim with Nautilus</div>
<section class="deploy">
<h3>Choose a V12 Bank Vault or a V15 Solvency Vault</h3>
<p>Preview an unsigned transaction with your cold address. Deployment locks real ERG and mints a vault NFT. Nautilus keeps your cold key separate from the bank’s hot key. Reclaim returns the vault’s ERG and NFT to your cold wallet.</p>
<div class="controls">
<div class="field"><label for="erg-amt">Genesis ERG (0.02–25.0)</label><input id="erg-amt" type="number" step="0.005" min="0.02" max="25.0" value="0.025"></div>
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
uvx valun-core mainnet zk-vault --owner-address &lt;YOUR_9F_MAINNET_ADDRESS&gt; --amount-erg 0.025</pre>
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
<div class="field grow bill-spec"><label for="bill-spec">Deterministic Work / Compute Predicate Spec</label><input id="bill-spec" type="text" value="repo:fitzss/valun-core#fail-to-pass-bugfix"></div>
<div class="field grow"><label for="bill-benef">Worker / Beneficiary 9... Address (optional; defaults to you)</label><input id="bill-benef" type="text" placeholder="9f... (leave blank for self-test)"></div>
<button type="button" id="btn-mint-bill">Mint V13 Real Bill (Nautilus)</button>
<button type="button" class="alt" id="btn-preview-bill">Preview Bill TX</button>
</div>
<div id="bill-tx-link" class="txlink"></div>
<pre id="bill-out">Ready. Issue real negotiable commercial paper on Ergo Mainnet from 0.05 ERG, or run:
uvx valun-core mainnet bill --buyer-address &lt;9F_ADDR&gt; --amount-erg 0.1 --spec "repo:owner/name#issue-1"</pre>
</section>

<section id="desks">
<div class="sec">4. Live Interactive Revenue Desks</div>
<p>Get Schnorr-signed quotes and unsigned V12 transaction plans. No wallet required. No funds move.</p>
<button type="button" id="run-quotes">Run All 3 Live Signed Quotes</button>
<div class="desks">
<div class="desk"><div><h3>Work-backed underwriting</h3><p>Price a capped guarantee for a 1 ERG bill after a bug fix passes its test.</p></div>
<button type="button" class="alt" data-desk="underwrite">Quote underwriting</button></div>
<div class="desk"><div><h3>Bill discount</h3><p>Compare the immediate bid on a covered 1 ERG bill with its face value at maturity.</p></div>
<button type="button" class="alt" data-desk="discount">Quote discount</button></div>
<div class="desk"><div><h3>Multilateral clearing</h3><p>Check the toll and net balance for three circular debts of 0.02 ERG each.</p></div>
<button type="button" class="alt" data-desk="clearing">Quote clearing</button></div>
</div>
<div id="quote-verdict" class="verdict" role="status"></div>
<pre id="out">Choose a desk or run all three to inspect the JSON receipts.</pre>
</section>

<div class="sec">5. Compiled Ergo 6.0.8 Mainnet Institutional Stack &amp; Live Proof-of-Reserves Watchdog</div>
<div class="meta">
{_contract_rows(bank_status, contracts)}
<div><strong>Bank hot key</strong> <code id="bank-key">{esc(card.bank_pubkey33.hex())}</code></div>
<div><strong>Gross revenue logged</strong> <code>{esc(_erg(rev.get("gross_revenue")))}</code> · <a href="/bank/mainnet">All contract balances ↗</a></div>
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
  if(!Number.isFinite(v)||v<0.02||v>25.0)throw new Error('Genesis funding must be between 0.02 and 25.0 ERG');
  return Math.round(v*1000000000);
}}

function billNano(){{
  const v=Number(bAmtEl.value);
  if(!Number.isFinite(v)||v<0.05||v>25.0)throw new Error('Real Bill face value must be between 0.05 and 25.0 ERG');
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


def privacy_lab(bank_status: dict[str, Any], card: Any) -> bytes:
    """Render the Live V15 Zero-Knowledge Dark-Pool & Public-Solvency Workbench (`GET /privacy`)."""
    esc = html.escape
    sc = bank_status.get("smart_contracts", {})
    mn = bank_status.get("mainnet", {})
    nh = bank_status.get("network_honesty", {})
    v15b = sc.get("v15_zk_dark_pool_bill", {})
    v15v = sc.get("v15_zk_solvency_vault", {})
    nums_h = str(sc.get("v15_nums_pedersen_h_hex") or "024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53")
    v15_proofs = str(sc.get("v15_vm_proofs_passed", "14/14"))
    total_vm = str(sc.get("total_ergo6_vm_proofs", "103/103"))
    live = nh.get("mainnet_rpc_live", mn.get("mainnet_rpc_live")) is True
    if live and _live_boxes(mn, "live_v15_dark_bills"):
        evidence = "Check the shielded bill on Ergo Mainnet Explorer. You’ll see the collateral and an R6 commitment, with no plaintext face value."
    elif live:
        evidence = "No shielded bills in this Ergo Mainnet snapshot. You can still run all four demos."
    else:
        evidence = "Ergo Mainnet is offline. You can still run the four demos on this peer."

    page = _page_head(
        "/privacy",
        "Valun V15 | Zero-Knowledge Dark-Pool Clearing & Public Solvency",
        "768B Ergo 6.0.8 Sigma L1 dark-pool bills: Pedersen splits, 1-of-4 ring factoring, "
        "Chaum-Pedersen viewing-key audits, anti-FTX public solvency. Zero SNARKs, zero trusted setup.",
        "og-privacy.png",
        stroke="A78BFA",
    ) + f"""<style>
{_CONSOLE_CSS}
:root{{--accent:#d1c2ff;--tint:var(--vio)}}
body{{background:radial-gradient(ellipse 74% 530px at 46% 0,#211b3b99,transparent),radial-gradient(ellipse 54% 380px at 92% 280px,#0c382944,transparent),#05070b}}
.card a{{display:block;font:600 14px/1.5 var(--mono);margin-top:6px}}
.evidence{{font-size:14px;margin-bottom:14px}}
.actions{{display:flex;gap:12px;align-items:stretch;flex-wrap:wrap;margin-top:12px}}
.actions .terminal{{flex:1 1 340px;min-width:0}}
#btn-run-all{{flex:1 1 270px;min-height:52px;font-size:16px;box-shadow:0 5px 28px #34d39918}}
summary{{cursor:pointer;color:var(--muted);font:13px/1.6 var(--mono)}}
.labs{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,460px),1fr));gap:14px;margin-top:14px}}
.lab{{min-width:0;background:#090d17;border:1px solid #413757;border-radius:14px;padding:18px;display:flex;flex-direction:column;gap:12px}}
.amount{{flex:0.7 1 110px}}
.spec{{flex:2.2 1 220px;min-width:min(100%,270px)}}
.deploy h3{{display:flex;gap:10px;align-items:center}}
.step{{font:700 14px/2 var(--mono);color:var(--accent);border:1px solid #5b4e82;border-radius:50%;background:#211937;flex:0 0 30px;text-align:center}}
.audit{{border-top:1px solid var(--line);padding-top:16px;margin-top:18px}}
@media(max-width:640px){{
  .lab{{padding:14px}}
  .grid{{margin-bottom:10px}}
  .card a,.card b{{font-size:13px}}
  .evidence{{font-size:13px}}
  .actions{{gap:8px}}
  #zk-spec{{font-size:13px}}
}}
</style></head><body><div class="wrap">
<header><div><a href="/">← Peer Observatory</a><a href="/bank">Smart-Contract Bank →</a></div>
<span class="pill"><span class="dot"></span><span>V15 ZK Dark-Pool · Ergo 6.0.8 · No trusted setup</span></span></header>
<h1>Private Dark-Pool Clearing. <em>Public proof of solvency.</em></h1>
<p class="sub">Shield a bill, audit its value, split it and check reserves across five hidden bills. <strong>Use sample data only.</strong> The peer receives your inputs and generates demo keys.</p>

<section class="grid">
<div class="card"><strong class="vio">{esc(str(v15b.get("ergo_tree_bytes", 768)))} B / {esc(str(v15v.get("ergo_tree_bytes", 582)))} B</strong><span>V15 bill / vault size</span><b>ErgoTree</b></div>
<div class="card"><strong class="em">{esc(v15_proofs)} · {esc(total_vm)}</strong><span>V15 / all VM proofs</span><b>Sigma 6.0.8</b></div>
{_privacy_card(mn, "live_v15_solvency_vaults", live)}
{_privacy_card(mn, "live_v15_dark_bills", live)}
</section>
<p class="evidence">{esc(evidence)}</p>
<div class="sec">Live secp256k1 proofs · No wallet or funds needed</div>
<div class="actions">
<button type="button" id="btn-run-all">Run All 4 Live ZK Proofs</button>
<div class="terminal"><code id="privacy-cmd">uvx valun-core privacy demo</code>
<button type="button" class="vio" hidden data-copy="privacy-cmd">Copy</button></div>
</div>
<div id="summary" class="verdict" role="status"></div>
<section class="labs">

<div class="lab">
<div><h3>1. Shield a Dark-Pool Bill + 1-of-4 House Ring</h3>
<p>Generates an unlinkable one-time DH stealth key (<code>R5</code>), hides face value inside Pedersen <code>C = v·H + r·G</code> (<code>R6</code>), encrypts the viewing-key envelope (<code>R9</code>), and attaches a verified 1-of-4 Acceptance House CDS Ring Signature.</p></div>
<div class="controls">
<div class="field amount"><label for="zk-amt">Amount (ERG)</label><input id="zk-amt" type="number" step="0.05" min="0.01" value="1.25"></div>
<div class="field spec"><label for="zk-spec">Sample work or trade</label><input id="zk-spec" type="text" value="gpu-cluster-clearing-epoch-15"></div>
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

<div class="sec">Ergo Mainnet · Real ERG and Nautilus signatures</div>
<section class="deploy">
<h3><span class="step">01</span>Deploy or reclaim a V15 Solvency Vault</h3>
<p>Preview the unsigned transaction with a cold address. Deploying locks ERG behind a 582 B contract. R6 tracks aggregate liabilities and R7 pins the bill contract. Action 2 returns the ERG and vault NFT to your cold wallet.</p>
<div class="controls">
<div class="field"><label for="mn-v15-amt">Vault ERG (0.02–25.0)</label><input id="mn-v15-amt" type="number" step="0.005" min="0.02" max="25.0" value="0.025"></div>
<div class="field grow"><label for="mn-v15-owner">Mainnet cold P2PK address</label><input id="mn-v15-owner" type="text" placeholder="9… required for unsigned preview"></div>
<button type="button" class="vio" id="btn-mn-vault">Connect Nautilus &amp; Deploy V15 Vault</button>
<button type="button" class="alt" id="btn-mn-vault-wd">Action 2 Reclaim ERG</button>
<button type="button" class="alt" id="btn-mn-vault-prev">Preview Vault TX</button>
</div>
<div id="mn-vault-link" class="txlink"></div>
<div id="vault-result" class="verdict" role="status"></div>
<pre id="out-mn-vault">uvx valun-core mainnet zk-vault --owner-address &lt;YOUR_9F_ADDR&gt; --amount-erg 0.025</pre>
</section>

<section class="deploy">
<h3><span class="step">02</span>Mint a shielded V15 bill</h3>
<p>The box shows its collateral in ERG. A Pedersen commitment in R6 hides the face value. The peer receives the private inputs and generates the viewing key. Save that key to audit the bill later.</p>
<div class="controls">
<div class="field"><label for="mn-b-hidden">Hidden Face (ERG, R6)</label><input id="mn-b-hidden" type="number" step="0.01" min="0.001" value="0.05"></div>
<div class="field"><label for="mn-b-box">Box Collateral (ERG)</label><input id="mn-b-box" type="number" step="0.005" min="0.005" max="25.0" value="0.01"></div>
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

<div class="sec">Compiled Unmodified Ergo 6.0.8 Mainnet V15 Covenants &amp; Zero-Trapdoor NUMS Generator</div>
<div class="meta">
{_contract_rows(bank_status, _V15_CONTRACTS)}
<div><strong>NUMS Pedersen Generator H:</strong> <code>{esc(nums_h)}</code> (<code>0x02 || sha256("valun/v15/pedersen-H/1:" || 0x02)</code> — zero trapdoor!)</div>
<div><strong>Peer Key:</strong> <code>{esc(card.bank_pubkey33.hex())}</code></div>
</div>

<nav><div><a href="/">Peer Observatory</a> · <a href="/bank">Smart-Contract Bank</a> · <a href="/bank/reserves.json">Signed Proof-of-Reserves JSON</a> · <a href="https://github.com/fitzss/valun-core">GitHub ↗</a></div>
<span>Native Ergo 6.0.8 Sigma Protocols · Zero Trusted Setup · Zero zk-SNARK Circuits · MIT</span></nav>

<script>
{_COPY_JS}
{_TX_LINK_JS}"""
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
      const n=j.matched_bills.length;
      const verified=j.matched_bills.filter(b=>b.audit_cert_stateless_verified===true).length;
      verdict(billResult,verified+'/'+n+' audit certificates verified',verified===n?'pass':'fail');
    }
  }catch(e){verdict(billResult,'Mainnet audit error','fail');outMnBill.textContent=e.message;}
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
    const result=passed===4?'4/4 LIVE SECP256K1 ZK PROOFS VERIFIED · 2 ATTACKS REJECTED':
      passed+'/4 VERIFIED · Review the failed checks below';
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
</script></div></body></html>"""
    return (page + script).encode("utf-8")
