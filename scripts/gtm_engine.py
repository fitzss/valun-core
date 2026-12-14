#!/usr/bin/env python3
"""Operator-driven X distribution for @bindvalun. Python 3.12+, stdlib only."""

import argparse
import base64
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unicodedata
from datetime import UTC, datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import parse_qsl, quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
QUEUE = ROOT / "distribution/GTM-QUEUE.json"
LOG = ROOT / "distribution/POST-LOG.jsonl"
ENV = Path(r"C:\Users\fitzd\.valun-secrets\x.env")
CANON = Path(r"C:\Users\fitzd\valun-canon\scripts\canon_lint.py")
KEYS = ("X_API_KEY", "X_API_SECRET", "X_ACCESS_TOKEN", "X_ACCESS_TOKEN_SECRET")
X = "https://api.x.com/2"
UPLOAD = "https://upload.twitter.com/1.1/media/upload.json"
PROFILE = "https://api.twitter.com/1.1/account/update_profile.json"
BANNER = "https://api.twitter.com/1.1/account/update_profile_banner.json"
PEER = "https://valun-peer.fly.dev"
GH = "https://api.github.com/repos"
ACCOUNT = "bindvalun"
STAGED = "staged_for_approval"


class GuardError(ValueError):
    """A local check failed. Messages must be safe to show to the operator."""


class APIError(Exception):
    """A remote request failed. Never include headers or the response body."""


# twitter-text v3 single-weight ranges. Count an entire emoji sequence once.
URL = re.compile(r"""https?://(?:(?![,;](?:https?://))[^\s<>"“”])+""", re.I)
PICTURE = r"[\U0001f000-\U0001faff\u2190-\u21ff\u2300-\u23ff\u25a0-\u27bf\u2b00-\u2bff©®™]\ufe0f?[\U0001f3fb-\U0001f3ff]?"
EMOJI = re.compile(
    rf"[\U0001f1e6-\U0001f1ff]{{2}}|[#*0-9]\ufe0f?\u20e3|"
    rf"\U0001f3f4[\U000e0020-\U000e007e]+\U000e007f|{PICTURE}(?:\u200d{PICTURE})*"
)


def x_weighted_length(text):
    def shorten(match):
        raw = match.group()
        link = raw.rstrip(".,!?;:'…。、！？’")
        while link and link[-1] in ")]}":
            end = link[-1]
            if link.count(end) <= link.count({")": "(", "]": "[", "}": "{"}[end]):
                break
            link = link[:-1]
        return "x" * 23 + raw[len(link):]

    text = URL.sub(shorten, unicodedata.normalize("NFC", text))
    text = EMOJI.sub(lambda m: "xx" if len(m[0]) > 1 else m[0], text)
    return sum(1 if n <= 0x10FF or 0x2000 <= n <= 0x200D or 0x2010 <= n <= 0x201F
               or 0x2032 <= n <= 0x2037 else 2 for n in map(ord, text))


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def words(text):
    return set(re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", text).casefold()))


def read_log(path):
    path = Path(path)
    if not path.exists():
        return []
    entries = []
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").split("\n"), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            raise GuardError(f"Invalid post log line {number}") from None
        if not isinstance(row, dict) or not any(row.get(k) for k in ("text", "sha256", "draft_text", "lookup_pending")):
            raise GuardError(f"Missing history on post log line {number}")
        entries.append(row)
    return entries


def check_history(text, entries):
    digest, tokens = sha256(text), words(text)
    for row in entries:
        old = row.get("text") or row.get("draft_text") or ""
        if digest in (row.get("sha256"), row.get("x_sha256")) or old == text:
            raise GuardError("Exact duplicate (SHA-256)")
        if tokens and old:
            previous = words(old)
            similarity = len(tokens & previous) / len(tokens | previous)
            if similarity >= 0.85:
                raise GuardError(f"Near duplicate (Jaccard {similarity:.3f})")


def check_duplicate(text, post_log_path):
    check_history(text, read_log(post_log_path))


def check_root_links(text, is_root):
    if is_root and re.search(r"https?://", text, re.I):
        raise GuardError("Outbound URL in root post")


BANNED = re.compile(
    r"\b(?:i hope this finds you well|game changer|revolutionary|guaranteed yield|"
    r"fdic|token launch|ico|100x|risk free backing|custodial pool|staking pool)\b"
)
AI_AGENT_COPY = re.compile(
    r"\b(?:ai\s+agents?|claude\s+code|cursor|\$0\s+(?:spend\s+)?cap|mandateguard|prompt\s+injection)\b",
    re.I,
)
STALE_METRICS = re.compile(
    r"\b(?:67\s*/\s*67|unspent\s+v15\s+vault|0c480f6d|7977a774)\b",
    re.I,
)
HELD_WEB_SYNC = "held_for_web_sync"
FUNDING = re.compile(
    r"\b(?:lock(?:ed|s|ing)?|settl(?:e[ds]?|ing|ement)|fund(?:ed|s|ing)?|"
    r"deposited|staked|secured|holds?|holding|backed|tvl|live)\b"
)
ERG_AMOUNT = re.compile(r"(?<![\w.,])(\d[\d,]*(?:\.\d+)?|\.\d+)\s*[kmb]?\s*(?:nano)?erg\b")
TX = re.compile(r"(?:https://explorer\.ergoplatform\.com/en/transactions/)?([0-9a-f]{64})", re.I)


def claims_funding(text):
    # Keep a zero disclosure local. It must never exempt a second positive amount.
    for clause in re.split(r"\.(?!\d)|[!?;]|\b(?:but|however)\b", text):
        mainnet = re.search(r"\bmain[\s-]?net\b", clause)
        amounts = ERG_AMOUNT.findall(clause)
        erg = amounts or re.search(r"\b(?:nano)?erg\b", clause)
        if not mainnet and (not erg or re.search(r"\btest[\s-]?net\b|\bvm\b", clause)):
            continue
        if not FUNDING.search(clause) and not (mainnet and amounts):
            continue
        if not erg and not re.search(r"\b(?:vaults?|tvl|reserves?|capital|collateral|deposits?|funded|funds)\b|total value locked", clause):
            continue
        if any(re.search("[1-9]", amount) for amount in amounts):
            return True
        if re.search(r"\b(?:tvl|total value locked)\s*(?:is|=|:)?\s*\$?[\d,.]*[1-9]", clause):
            return True
        if amounts or re.search(r"\b(?:zero|no)\s+(?:nano)?erg\b", clause):
            continue
        if re.search(r"\btvl\s*(?:is|=|:)?\s*\$?0(?:\.0+)?(?![\d.])", clause):
            continue
        if not re.search(r"\b(?:no|not|never|yet to)\s+(?:real |live )?(?:erg |funds? )?(?:is |has been )?(?:locked|settled|funded)\b", clause):
            return True
    return False


def check_evidence_and_voice(text, mainnet_funded_tx=None):
    clean = unicodedata.normalize("NFKC", text).casefold()
    clean = re.sub(r"[\u200b-\u200d\ufeff]", "", clean)
    if BANNED.search(re.sub(r"[\s_‐‑–—-]+", " ", clean)):
        raise GuardError("Forbidden hype or custodial language")
    if mainnet_funded_tx and not TX.fullmatch(mainnet_funded_tx):
        raise GuardError("Expected a 64-hex Ergo funding transaction ID or explorer URL")
    if not mainnet_funded_tx and claims_funding(URL.sub(" ", clean)):
        raise GuardError("Mainnet funding claim requires --mainnet-funded-tx")


def canon_check(texts):
    if not CANON.is_file():
        return "unavailable"
    with tempfile.NamedTemporaryFile(suffix=".txt", delete_on_close=False) as copy:
        copy.write("\n\n".join(texts).encode())
        copy.close()
        result = subprocess.run([sys.executable, "-X", "utf8", str(CANON), copy.name],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if result.returncode:
            raise GuardError("Canon lint failed (overlap, terminology or linter error)")
    return "passed"


def load_credentials():
    path = Path(os.environ.get("X_ENV_PATH") or ENV)
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError):
        raise GuardError("Cannot read X credentials. Check X_ENV_PATH.") from None
    values = {}
    for line in lines:
        key, _, value = line.strip().removeprefix("export ").partition("=")
        if key.strip() in KEYS:
            values[key.strip()] = value.strip().strip("'\"")
    if not all(values.get(k) for k in KEYS):
        raise GuardError("Missing OAuth credentials in X environment file")
    return values


def percent(value):
    return quote(str(value), safe="~-._")


def oauth_header(method, url, credentials, form=None, *, nonce=None, timestamp=None, include_version=True):
    """RFC 5849 §3.4. Only application/x-www-form-urlencoded contributes body pairs."""
    oauth = {
        "oauth_consumer_key": credentials["X_API_KEY"],
        "oauth_token": credentials["X_ACCESS_TOKEN"],
        "oauth_nonce": nonce or secrets.token_hex(16),
        "oauth_timestamp": str(int(time.time()) if timestamp is None else timestamp),
        "oauth_signature_method": "HMAC-SHA1",
    }
    if include_version:
        oauth["oauth_version"] = "1.0"
    parsed = urlsplit(url)
    authority = parsed.hostname
    if parsed.port and (parsed.scheme, parsed.port) not in (("https", 443), ("http", 80)):
        authority += f":{parsed.port}"
    base_uri = f"{parsed.scheme}://{authority}{parsed.path or '/'}"
    pairs = parse_qsl(parsed.query, keep_blank_values=True) + list(oauth.items())
    if form:
        pairs.extend(form.items() if isinstance(form, dict) else form)
    encoded = sorted((percent(k), percent(v)) for k, v in pairs if k != "oauth_signature")
    params = "&".join(f"{k}={v}" for k, v in encoded)
    base = "&".join(map(percent, (method.upper(), base_uri, params)))
    key = percent(credentials["X_API_SECRET"]) + "&" + percent(credentials["X_ACCESS_TOKEN_SECRET"])
    signature = hmac.digest(key.encode(), base.encode(), "sha1")
    oauth["oauth_signature"] = base64.b64encode(signature).decode("ascii")
    return "OAuth " + ", ".join(f'{k}="{percent(v)}"' for k, v in sorted(oauth.items()))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # Never forward a signed request to a redirect target.


def multipart(fields, content, mime):
    boundary = secrets.token_hex(24)
    body = bytearray()
    for key, value in fields.items():
        body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    body.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="media"; filename="media"\r\n'
                f'Content-Type: {mime}\r\n\r\n'.encode())
    body.extend(content)
    body.extend(f"\r\n--{boundary}--\r\n".encode())
    return bytes(body), f"multipart/form-data; boundary={boundary}"


def request(method, url, credentials=None, *, query=None, payload=None, form=None, upload=None):
    if query:
        url += "?" + urlencode(query)
    headers = {"User-Agent": "valun-core-gtm", "Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif upload is not None:
        data, headers["Content-Type"] = multipart(*upload)
    if credentials:
        if not (url.startswith(X + "/") or url.split("?")[0] in (UPLOAD, PROFILE, BANNER)):
            raise GuardError("Refusing to send OAuth credentials outside X")
        headers["Authorization"] = oauth_header(method, url, credentials, form)
    try:
        req = Request(url, data=data, headers=headers, method=method)
        with build_opener(NoRedirect()).open(req, timeout=30) as response:
            raw = response.read()
        result = json.loads(raw) if raw else {}  # APPEND may return 204
    except HTTPError as exc:
        raise APIError(f"HTTP {exc.code}") from None
    except (OSError, ValueError, HTTPException):
        raise APIError("Connection failure or invalid JSON response") from None
    if not isinstance(result, dict) or result.get("errors"):
        raise APIError("API returned errors")
    if credentials:
        decoded = json.dumps(result, ensure_ascii=False)
        if any(value in decoded for value in credentials.values()):
            raise APIError("Unexpected credentials in response")
    return result


def identity(credentials):
    me = request("GET", X + "/users/me", credentials, query={"user.fields": "public_metrics"})["data"]
    if me["username"].casefold() != ACCOUNT:
        raise GuardError("OAuth account is not @bindvalun")
    return me


MEDIA = {".png": ("image/png", "tweet_image"), ".jpg": ("image/jpeg", "tweet_image"),
         ".jpeg": ("image/jpeg", "tweet_image"), ".mp4": ("video/mp4", "tweet_video")}
CHUNK = 4 * 1024 * 1024


def media_info(path, required=True):
    if path.suffix.lower() not in MEDIA:
        raise GuardError("Expected PNG, JPG or MP4 media")
    mime, category = MEDIA[path.suffix.lower()]
    size = path.stat().st_size if path.is_file() else 0
    if required and not size:
        raise GuardError(f"Missing or empty media file {path.name}")
    return {"path": str(path), "media_type": mime, "media_category": category, "total_bytes": size}


def numeric_id(value):
    if not re.fullmatch(r"[1-9][0-9]{0,19}", str(value)):
        raise GuardError("Expected a decimal X ID")
    return str(value)


def upload_media(path, credentials):
    info = media_info(path)
    mime = info["media_type"]
    category = info["media_category"]
    with path.open("rb") as stream:
        if category == "tweet_image":
            result = request("POST", UPLOAD, credentials, upload=({"media_category": category}, stream.read(), mime))
        else:
            result = request("POST", UPLOAD, credentials, form={
                "command": "INIT", "media_type": mime, "media_category": category, "total_bytes": info["total_bytes"]
            })
            media_id = numeric_id(result.get("media_id_string") or result.get("media_id"))
            for index, chunk in enumerate(iter(lambda: stream.read(CHUNK), b"")):
                fields = {"command": "APPEND", "media_id": media_id, "segment_index": index}
                request("POST", UPLOAD, credentials, upload=(fields, chunk, mime))
            result = request("POST", UPLOAD, credentials, form={"command": "FINALIZE", "media_id": media_id})
            result.setdefault("media_id_string", media_id)
    media_id = numeric_id(result.get("media_id_string") or result.get("media_id"))
    if "processing_info" not in result:
        return media_id  # Synchronous upload or FINALIZE.
    for attempt in range(61):
        processing = result.get("processing_info")
        if not processing:
            raise APIError("Missing media processing status")
        if processing.get("state") == "succeeded":
            return media_id
        if processing.get("state") not in ("pending", "in_progress"):
            raise APIError("Media processing failed")
        if attempt == 60:
            break
        time.sleep(min(60, max(1, int(processing.get("check_after_secs", 2)))))
        result = request("GET", UPLOAD, credentials, query={"command": "STATUS", "media_id": media_id})
    raise APIError("Media processing timed out")


def atomic_write(path, content):
    # Keep the old file intact if writing, flushing or replacing fails.
    temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with temp:
            temp.write(content.encode())
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def sync_history(entries, credentials, owner):
    """Resolve the five migration IDs in one request. Never guess published wording."""
    pending = [row for row in entries if row.get("lookup_pending")]
    if not pending:
        return
    ids = ",".join(numeric_id(row["tweet_id"]) for row in pending)
    result = request("GET", X + "/tweets", credentials,
                     query={"ids": ids, "tweet.fields": "author_id,note_tweet,entities"})
    tweets = {t["id"]: t for t in result.get("data", [])}
    for row in pending:
        tweet = tweets.get(row["tweet_id"])
        if not tweet or tweet.get("author_id") != owner:
            raise GuardError("Cannot confirm all Dec 13 posts for @bindvalun")
        body = tweet.get("note_tweet") or tweet
        text = body["text"]
        # X appends shortened links for attachments and substitutes t.co in prose.
        for link in body.get("entities", {}).get("urls", []):
            expanded = link.get("expanded_url", link["url"])
            if re.search(r"/status/\d+/(?:video|photo)/\d+", expanded):
                expanded = ""
            text = text.replace(link["url"], expanded)
        text = text.rstrip()
        if not text:
            raise GuardError("Empty migration post")
        row.update(text=text, sha256=sha256(text), x_sha256=sha256(body["text"]), source="x_lookup")
        row.pop("lookup_pending")
        row.pop("draft_text", None)
    atomic_write(LOG, "".join(json.dumps(row, ensure_ascii=True) + "\n" for row in entries))


def live_credentials():
    credentials = load_credentials()
    account = identity(credentials)
    return credentials, account["id"]


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError:
        raise GuardError(f"Invalid JSON in {path.name}") from None


def slots_in(queue):
    if queue.get("account", ACCOUNT) != ACCOUNT:
        raise GuardError("Wrong account in queue")
    slots = queue["slots"]
    if not slots or len({s["id"] for s in slots}) != len(slots):
        raise GuardError("Empty queue or duplicate slot ID")
    return slots


def select_slot(args):
    """Resolve an ad-hoc post, a JSON thread, or a named slot in a mutable queue."""
    if args.command in ("post", "reply"):
        return None, {"id": args.campaign, "in_reply_to": args.reply_to,
                      "posts": [{"text": args.text, "media": args.media, "quote": args.quote}]}
    if args.slot and getattr(args, "slot_id", None) and args.slot != args.slot_id:
        raise GuardError("Conflicting slot IDs")
    name = args.slot or getattr(args, "slot_id", None)
    source = getattr(args, "file", None)
    if source:
        path = Path(source)
        if path.is_file():
            content = read_json(path)
            if isinstance(content, dict) and "slots" in content:
                args.queue = path
            else:
                if name:
                    raise GuardError("Use --slot with a queue file")
                if isinstance(content, list):
                    content = {"posts": content}
                content.setdefault("id", path.stem)
                return None, content
        elif not name:
            name = source
        elif source != name:
            raise GuardError("Conflicting thread sources")
    if not name:
        raise GuardError("Provide --file or a slot ID")
    queue = read_json(args.queue)
    for slot in slots_in(queue):
        if slot["id"] == name:
            return queue, slot
    raise GuardError("Unknown queue slot or missing thread file")


def inspect_copy(text, is_root, history, args, *, funded_tx=None):
    if not isinstance(text, str) or not text.strip():
        raise GuardError("Empty post")
    length = x_weighted_length(text)
    if length > 280 and not args.allow_long:
        raise GuardError(f"Over 280 weighted characters ({length})")
    if not args.allow_root_link:
        check_root_links(text, is_root)
    if is_root and re.search(r"(?<!\w)(?:@[a-zA-Z0-9_]+|#[^\W\d_]\w*)", URL.sub(" ", text)):
        raise GuardError("No mentions or hashtags in roots")
    if not args.force_dup:
        check_history(text, history)
    tx = funded_tx if funded_tx is not None else args.mainnet_funded_tx
    check_evidence_and_voice(text, tx)
    return {"weighted_length": length, "length": "override" if length > 280 else "passed",
            "duplicates": "override" if args.force_dup else "passed",
            "root_links": "override" if args.allow_root_link else "passed",
            "voice": "passed", "funding_tx": tx, "evidence": "passed"}


def check_cold_audit_rules(texts):
    joined = "\n".join(texts)
    if AI_AGENT_COPY.search(joined) and re.search(r"#mainnet-live\b", joined, re.I):
        raise GuardError("AI-agent / $0-cap posts must link https://fitzss.github.io/valun-core/ instead of #mainnet-live")
    if STALE_METRICS.search(joined):
        raise GuardError("Stale metric or spent V15 box cited; use current GTM_CONTEXT.md figures (26+ TXs, 103/103 VM proofs, V17 df41443ff8ab)")


def plan(slot, history, args, *, lint=False):
    """Validate the complete chain before any account access, upload or post."""
    posts = slot["posts"]
    if not isinstance(posts, list) or not posts:
        raise GuardError("Expected a nonempty posts array")
    staged = slot.get("status") == STAGED
    if args.execute and slot.get("status") == HELD_WEB_SYNC:
        raise GuardError("Slot is held pending Session 2 web fixes (/privacy & #mainnet-live). Confirm GTM_CONTEXT.md first.")
    if args.execute and slot.get("status", "ready") not in ("ready", "scheduled"):
        raise GuardError("Slot is staged, already posted or interrupted. Review manually.")
    raw_texts = [item if isinstance(item, str) else item["text"] for item in posts]
    check_cold_audit_rules(raw_texts)
    if slot.get("status") == "scheduled" or "scheduled_at" in slot:
        due = datetime.fromisoformat(slot["scheduled_at"])
        if due.tzinfo is None:
            raise GuardError("Schedule needs a UTC offset")
        if args.execute and datetime.now(UTC) < due:
            raise GuardError("Slot is not due yet")
    parent = slot.get("in_reply_to")
    if parent is not None:
        parent = numeric_id(parent)
    steps = []
    for index, item in enumerate(posts, 1):
        post = {"text": item} if isinstance(item, str) else item
        if args.execute and (post.get("status") == STAGED or post.get("target")):
            raise GuardError("Review each targeted reply separately")
        if staged:
            parent = numeric_id(post["in_reply_to"]) if post.get("in_reply_to") else "<review-target>"
        elif "in_reply_to" in post:
            if index > 1 or parent is not None:
                raise GuardError("A thread can only declare one initial reply target")
            parent = numeric_id(post["in_reply_to"])
        text = post["text"]
        checks = inspect_copy(text, parent is None, history, args, funded_tx=args.mainnet_funded_tx or slot.get("mainnet_funded_tx"))
        payload = {"text": text}
        if parent is not None:
            payload["reply"] = {"in_reply_to_tweet_id": parent}
        if post.get("quote") is not None:
            payload["quote_tweet_id"] = numeric_id(post["quote"])
        step = {"payload": payload, "checks": checks}
        if post.get("media"):
            path = Path(post["media"])
            if args.command not in ("post", "reply"):
                path = ROOT / path
            info = media_info(path, required=args.execute or (lint and not args.skip_media_check))
            step["upload"] = info
            checks["media"] = "present" if info["total_bytes"] else "missing"
            payload["media"] = {"media_ids": [f"<media-{index}>"]}
        history.append({"text": text})
        steps.append(step)
        parent = f"<post-{index}>"
    return steps


def emit(value):
    print(json.dumps(value, ensure_ascii=False, indent=2))


def lint_queue(args):
    queue = read_json(args.queue)
    history = read_log(LOG)
    errors, texts = [], []
    for slot in slots_in(queue):
        if slot.get("status") == "posted":
            continue
        try:
            steps = plan(slot, history, args, lint=True)
            texts.extend(step["payload"]["text"] for step in steps)
            counts = ", ".join(str(step["checks"]["weighted_length"]) for step in steps)
            print(f"PASS {slot['id']} ({counts})")
        except GuardError as error:
            errors.append(f"{slot['id']} — {error}")
    if errors:
        raise GuardError("\n".join(errors))
    canon = canon_check(texts)
    print(f"PASS {len(texts)} posts, canon {canon}, media {'skipped' if args.skip_media_check else 'checked'}")
    if any(row.get("lookup_pending") for row in history):
        print("History check provisional until sync-log resolves the published text.")


def publish(args):
    queue, slot = select_slot(args)
    history = read_log(LOG)
    pending = any(row.get("lookup_pending") for row in history)
    steps = plan(slot, history.copy(), args)
    canon = canon_check([step["payload"]["text"] for step in steps])
    if not args.execute:
        emit({"dry_run": True, "campaign": slot["id"], "status": slot.get("status", "ready"),
              "scheduled_at": slot.get("scheduled_at"), "canon": canon,
              "history_lookup_pending": pending, "steps": steps})
        return

    credentials, owner = live_credentials()
    copy = json.dumps([slot["id"], steps], ensure_ascii=False)
    if any(value in copy for value in credentials.values()):
        raise GuardError("Refusing to publish credentials")
    if pending:
        sync_history(history, credentials, owner)
        steps = plan(slot, history, args)
    ids = []

    def save(status):
        if queue is not None:
            slot.update(status=status, tweet_ids=ids)
            atomic_write(args.queue, json.dumps(queue, indent=2, ensure_ascii=False) + "\n")

    with LOG.open("a+b") as log:
        if log.tell():
            log.seek(-1, os.SEEK_END)
            if log.read(1) != b"\n":
                log.write(b"\n")
        for step in steps:
            if ids:
                time.sleep(args.delay_sec)
            payload = step["payload"]
            if ids:
                payload["reply"]["in_reply_to_tweet_id"] = ids[-1]
            if "upload" in step:
                payload["media"]["media_ids"] = [upload_media(Path(step["upload"]["path"]), credentials)]
            save("posting")
            result = request("POST", X + "/tweets", credentials, payload=payload)
            tweet_id = numeric_id(result["data"]["id"])
            ids.append(tweet_id)
            entry = {"tweet_id": tweet_id, "posted_at": datetime.now(UTC).isoformat(),
                     "campaign": slot["id"], "text": payload["text"], "sha256": sha256(payload["text"]),
                     "in_reply_to": payload.get("reply", {}).get("in_reply_to_tweet_id"),
                     "quote": payload.get("quote_tweet_id"), "mainnet_funded_tx": args.mainnet_funded_tx}
            log.write((json.dumps(entry, ensure_ascii=True) + "\n").encode())
            log.flush()
            os.fsync(log.fileno())
            save("posted" if len(ids) == len(steps) else "partial")
            print(f"https://x.com/{ACCOUNT}/status/{tweet_id}", flush=True)


def profile(args):
    payload = {key: getattr(args, key) for key in ("name", "description", "url") if getattr(args, key) is not None}
    if not payload or ("name" in payload and not args.name.strip()):
        raise GuardError("Supply profile fields and a nonempty name if changing it")
    if args.url and (urlsplit(args.url).scheme not in ("http", "https") or not urlsplit(args.url).hostname):
        raise GuardError("Expected a profile website URL")
    text = "\n".join(payload.values())
    history = read_log(LOG)
    checks = inspect_copy(text, False, history, args)
    for key in ("name", "description"):
        if payload.get(key) and not args.force_dup:
            check_history(payload[key], history)
    checks["canon"] = canon_check([text])
    if not args.execute:
        emit({"dry_run": True, "payload": payload, "checks": checks})
        return
    credentials, owner = live_credentials()
    if any(value in text for value in credentials.values()):
        raise GuardError("Refusing to publish credentials")
    sync_history(history, credentials, owner)
    for value in (text, args.name, args.description):
        if value and not args.force_dup:
            check_history(value, history)
    request("POST", PROFILE, credentials, form=payload)
    print("Profile updated")


def status_report():
    report = {"errors": {}}

    def collect(key, fetch):
        try:
            report[key] = fetch()
        except (GuardError, APIError) as error:
            report["errors"][key] = str(error)
        except (KeyError, TypeError, AttributeError, ValueError):
            report["errors"][key] = "Unexpected response schema"

    credentials = {}

    def account():
        credentials.update(load_credentials())
        return identity(credentials)

    collect("account", account)
    if "account" in report:
        uid = numeric_id(report["account"]["id"])

        def timeline(kind):
            result = request("GET", f"{X}/users/{uid}/{kind}", credentials,
                             query={"max_results": 10, "tweet.fields": "created_at,public_metrics,author_id"})
            return result.get("data", [])[:10]

        collect("tweets", lambda: timeline("tweets"))
        collect("mentions", lambda: timeline("mentions"))

    def bank():
        result = request("GET", PEER + "/bank/status")
        mainnet = result.get("mainnet", result)
        honesty = result.get("network_honesty", {})
        consensus = mainnet.get("consensus", {})
        reachable = consensus.get("sources_reachable")
        return {"mainnet_height": mainnet.get("mainnet_height", honesty.get("mainnet_height")),
                "quorum": f"{reachable}/3" if reachable is not None else None,
                "dual_node_verified": consensus.get("dual_node_verified", honesty.get("dual_node_verified")),
                "alerts": consensus.get("alerts", []), "vault_live": honesty.get("mainnet_vault_live")}

    def repository():
        repo = request("GET", GH + "/fitzss/valun-core")
        return {"stars": repo["stargazers_count"], "forks": repo["forks_count"],
                "open_issues_including_prs": repo["open_issues_count"]}

    collect("health", lambda: request("GET", PEER + "/health"))
    collect("bank", bank)
    collect("github", repository)
    for repo, issue in (("BetterMoneyLabs/basis-tracker", 29), ("celaut-project/nodo", 711)):
        collect(f"{repo}#{issue}", lambda: request("GET", f"{GH}/{repo}/issues/{issue}")["comments"])
    return report


def compact(text):
    return " ".join(str(text).split())[:160]


def print_status(report):
    if "account" in report:
        print(f"@{ACCOUNT}  {report['account'].get('public_metrics', {}).get('followers_count', '?')} followers")
    for kind in ("tweets", "mentions"):
        for post in report.get(kind, []):
            metrics = post.get("public_metrics", {})
            print(f"{kind}  {post['id']}  {metrics.get('like_count', 0)} likes  "
                  f"{metrics.get('reply_count', 0)} replies  {compact(post['text'])}")
    if "health" in report:
        health = report["health"]
        print(f"Peer  ok={health.get('ok')}  senders={health.get('unique_external_senders')}  "
              f"envelopes={health.get('inbound_envelopes')}")
    for key in ("bank", "github"):
        if key in report:
            print(key, " ".join(f"{k}={v}" for k, v in report[key].items()))
    for key, value in report.items():
        if "#" in key:
            print(f"{key}  {value} comments")
    for key, error in report["errors"].items():
        print(f"{key} unavailable ({error})")


QUERIES = (
    '("Claude Code" OR Cursor OR MCP) ("agent wallet" OR "prompt injection" OR "spending limits")',
    '(x402 OR "agent payments") (credit OR wallet OR clearing)',
    '(Ergo OR ChainCash OR Celaut OR "Bitcoin SPV") (settlement OR reserves OR clearing)',
    '("zero knowledge" OR Zcash OR Sigma) ("proof of solvency" OR "selective disclosure")',
)
SPAM = re.compile(r"\b(?:mcap|memecoins?|airdrop|presale|pump(?:ing)?|memetoken)\b|"
                  r"\b0x[a-f0-9]{6,}|\$[a-z][a-z0-9_]*\b", re.I)


def radar(credentials, queries, limit):
    results = {}
    for query in dict.fromkeys(queries):
        response = request("GET", X + "/tweets/search/recent", credentials, query={
            "query": f"{query} -is:retweet -from:{ACCOUNT} lang:en", "max_results": 10,
            "expansions": "author_id", "user.fields": "public_metrics",
            "tweet.fields": "public_metrics,created_at,author_id",
        })
        users = {u["id"]: u for u in response.get("includes", {}).get("users", [])}
        for post in response.get("data", [])[:10]:
            author = users.get(post["author_id"])
            if not author or author["username"].casefold() == ACCOUNT or SPAM.search(post["text"]):
                continue
            followers = author.get("public_metrics", {}).get("followers_count", 0)
            metrics = post.get("public_metrics", {})
            engagement = sum(metrics.get(k + "_count", 0) for k in ("like", "reply", "quote", "retweet"))
            results[post["id"]] = {
                "url": f"https://x.com/{author['username']}/status/{post['id']}",
                "followers": followers, "engagement": engagement, "text": compact(post["text"]),
                "score": round(math.log1p(followers) + 2 * math.log1p(engagement), 3),
            }
    return sorted(results.values(), key=lambda row: row["score"], reverse=True)[:limit]


def parser():
    root = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = root.add_subparsers(dest="command", required=True)

    def command(name, help_text):
        return commands.add_parser(name, help=help_text, allow_abbrev=False)

    status = command("status", "Live account, peer, bank and GitHub report")
    status.add_argument("--json", action="store_true")
    search = command("radar", "Find reply opportunities without posting")
    search.add_argument("--query", action="append", help="Repeat for multiple searches")
    search.add_argument("--max-results", type=int, choices=range(1, 11), default=10)
    search.add_argument("--json", action="store_true")
    sync = command("sync-log", "Fetch pending Dec 13 post text and persist verified hashes")
    sync.add_argument("--execute", action="store_true")
    upload = command("upload-media", "Preview or upload one image or MP4")
    upload.add_argument("file", type=Path)
    upload.add_argument("--execute", action="store_true")
    lint = command("lint", "Check all unpublished posts, including staged replies")
    lint.add_argument("--queue", type=Path, default=QUEUE)
    lint.add_argument("--skip-media-check", action="store_true")
    lint.set_defaults(execute=False, force_dup=False, allow_root_link=False, allow_long=False, mainnet_funded_tx=None)
    for name in ("post", "reply", "thread", "run-slot", "profile"):
        sub = command(name, f"Preview {name} or send with --execute")
        sub.add_argument("--execute", action="store_true")
        sub.add_argument("--allow-long", action="store_true")
        sub.add_argument("--force-dup", action="store_true")
        sub.add_argument("--allow-root-link", action="store_true")
        sub.add_argument("--mainnet-funded-tx", metavar="CONFIRMED_TXID")
        if name in ("post", "reply"):
            sub.add_argument("--text", required=True)
            sub.add_argument("--reply-to", required=name == "reply")
            sub.add_argument("--quote")
            sub.add_argument("--campaign", default="manual")
            sub.add_argument("--media")
        elif name == "profile":
            for field in ("name", "description", "url"):
                sub.add_argument("--" + field)
        else:
            sub.add_argument("--queue", type=Path, default=QUEUE)
            sub.add_argument("--slot")
            sub.add_argument("--delay-sec", type=float, default=15)
            if name == "thread":
                sub.add_argument("--file", help="JSON thread file or queue slot ID")
            else:
                sub.add_argument("slot_id", nargs="?")
    return root


def dispatch(args):
    if args.command == "status":
        report = status_report()
        emit(report) if args.json else print_status(report)
        return int(bool(report["errors"]))
    if args.command == "radar":
        rows = radar(load_credentials(), args.query or QUERIES, args.max_results)
        if args.json:
            emit(rows)
        else:
            for row in rows:
                print(f"{row['url']}  {row['followers']} followers  {row['engagement']} interactions\n{row['text']}")
            if not rows:
                print("No matching opportunities")
    elif args.command == "lint":
        lint_queue(args)
    elif args.command == "sync-log":
        history = read_log(LOG)
        count = sum(bool(row.get("lookup_pending")) for row in history)
        if count and args.execute:
            sync_history(history, *live_credentials())
        emit({"dry_run": not args.execute, "pending_before": count,
              "synced": count if args.execute else 0})
    elif args.command == "upload-media":
        info = media_info(args.file)
        if args.execute:
            credentials, _ = live_credentials()
            emit({"media_id": upload_media(args.file, credentials)})
        else:
            emit({"dry_run": True, "upload": info})
    elif args.command == "profile":
        profile(args)
    else:
        delay = getattr(args, "delay_sec", 0)
        if not math.isfinite(delay) or delay < 0:
            raise GuardError("Expected a nonnegative delay")
        publish(args)
    return 0


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if getattr(args, "execute", False):
            # Serialize local operators across history checks, uploads and replies.
            lock = LOG.with_suffix(".lock")
            try:
                lock.touch(exist_ok=False)
            except FileExistsError:
                raise GuardError("Another write is in progress. Check POST-LOG.lock.") from None
            try:
                return dispatch(args)
            finally:
                lock.unlink()
        return dispatch(args)
    except (GuardError, APIError) as error:
        print(f"Stopped — {error}", file=sys.stderr)
    except (OSError, KeyError, TypeError, ValueError, AttributeError, subprocess.TimeoutExpired):
        print("Stopped — check input files, API response schema and local permissions", file=sys.stderr)
    return 1


if __name__ == "__main__":
    for output in (sys.stdout, sys.stderr):
        output.reconfigure(encoding="utf-8")
    sys.exit(main())
