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
<a href="https://fitzss.github.io/valun-core/">Interactive Portal ↗</a>
<a href="/health">Health JSON</a>
<a href="/valun/p2p/card.json">Signed PeerCard JSON</a>
<a href="https://github.com/fitzss/valun-core">GitHub ↗</a>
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
