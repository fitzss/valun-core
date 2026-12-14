"""Offline tests. All authenticated requests, sleeps and writes are isolated."""

import io
import json
from pathlib import Path
import tempfile
import uuid
from urllib.error import HTTPError
from urllib.parse import parse_qs

import pytest

from scripts import gtm_engine as g


DUMMY = dict(zip(g.KEYS, ("client-key", "client-secret", "access-token", "access-secret")))
SEEDS = ["2132252803150320053", "2132252809299206206", "2132252813992358199",
         "2132252818946064528", "2132262346823217523"]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected network request, credential read or sleep")

    monkeypatch.setattr(g, "build_opener", unexpected)
    monkeypatch.setattr(g, "ENV", Path("unused.env"))
    monkeypatch.delenv("X_ENV_PATH", raising=False)
    monkeypatch.setattr(g.time, "sleep", unexpected)


@pytest.fixture
def scratch():
    # Use an ordinary inherited ACL on Windows sandbox hosts where Python's
    # 0700 temp directories exclude the sandbox's restricted token.
    path = Path(tempfile.gettempdir()) / f"gtm-test-{uuid.uuid4().hex}"
    path.mkdir()
    try:
        yield path
    finally:
        for file in path.iterdir():
            file.unlink()
        path.rmdir()


@pytest.fixture
def workspace(scratch, monkeypatch):
    monkeypatch.setattr(g, "LOG", scratch / "posts.jsonl")
    monkeypatch.setattr(g, "QUEUE", scratch / "queue.json")
    monkeypatch.setattr(g, "CANON", scratch / "absent.py")
    monkeypatch.setattr(g, "load_credentials", lambda: DUMMY)
    return scratch


def write_queue(slots):
    g.QUEUE.write_text(json.dumps({"slots": slots}), encoding="utf-8")


def write_log(*entries):
    g.LOG.write_text("".join(json.dumps(row) + "\n" for row in entries), encoding="utf-8")


@pytest.mark.parametrize(("text", "count"), [
    ("", 0), ("a" * 280, 280), ("漢字", 4), ("e\u0301", 1), ("—→", 3),
    ("🚀", 2), ("🇺🇸", 2), ("👍🏽", 2), ("👨‍👩‍👧‍👦", 2), ("1️⃣", 2), ("❤️", 2),
    ("https://x.co", 23), ("https://example.org/" + "x" * 400, 23),
    ("http://a.io\nHTTPS://b.org/?a=1&b=3", 47),
    ("http://a.io,https://b.org", 47),
    ("(https://example.com/a_(b)).", 26), ("See https://foo.com, now!", 33),
])
def test_weighted_length(text, count):
    assert g.x_weighted_length(text) == count


def test_oauth_rfc5849_signature_and_normalization():
    # RFC 5849 §3.4.1: repeated a3, an empty value, escaped reserved octets.
    credentials = dict(zip(g.KEYS, ("9djdj82h48djs9d2", "j49sk3j29djd", "kkk9d7dh3k39sjv7", "dh893hdasih9")))
    url = "http://EXAMPLE.com:80/request?b5=%3D%253D&a3=a&c%40=&a2=r%20b"
    options = {"nonce": "7d8f3e4a", "timestamp": 137131201, "include_version": False}
    form = [("c2", ""), ("a3", "2 q")]
    header = g.oauth_header("POST", url, credentials, form, **options)
    assert 'oauth_signature="r6%2FTJjbCOr97%2F%2BUU0NsvSne7s5g%3D"' in header
    assert header == g.oauth_header("post", url, credentials, form[::-1], **options)
    assert header != g.oauth_header("post", url, credentials, **options)


def test_request_signs_only_form_and_query(monkeypatch):
    requests = []

    class Opener:
        def open(self, req, timeout):
            requests.append(req)
            return io.BytesIO(b"{}")

    monkeypatch.setattr(g, "build_opener", lambda handler: Opener())
    monkeypatch.setattr(g.time, "time", lambda: 17)
    monkeypatch.setattr(g.secrets, "token_hex", lambda n: "nonce")
    g.request("POST", g.X + "/tweets", DUMMY, payload={"text": "a & b"})
    g.request("POST", g.PROFILE, DUMMY, form={"name": "a & b"})
    g.request("POST", g.UPLOAD, DUMMY, upload=({"command": "APPEND"}, b"\x00\xff", "video/mp4"))
    g.request("GET", g.UPLOAD, DUMMY, query={"command": "STATUS", "media_id": "12"})
    g.request("GET", g.PEER + "/health")
    for req, form in zip(requests[:4], [None, {"name": "a & b"}, None, None], strict=True):
        assert req.get_header("Authorization") == g.oauth_header(req.method, req.full_url, DUMMY, form)
        assert 'oauth_version="1.0"' in req.get_header("Authorization")
    assert json.loads(requests[0].data)["text"] == "a & b"
    assert parse_qs(requests[1].data.decode()) == {"name": ["a & b"]}
    assert b'name="media"' in requests[2].data and b"\x00\xff" in requests[2].data
    assert "Authorization" not in requests[4].headers
    with pytest.raises(g.GuardError):
        g.request("GET", "https://api.x.com.evil.invalid/2/users/me", DUMMY)


def test_credentials_redaction(scratch, monkeypatch, capsys):
    path = scratch / "x.env"
    monkeypatch.setenv("X_ENV_PATH", str(path))
    path.write_text("X_API_KEY=do-not-log\n", encoding="utf-8")
    with pytest.raises(g.GuardError) as result:
        g.load_credentials()
    assert "do-not-log" not in str(result.value)
    path.write_text("\n".join(f'export {k}="{v}"' for k, v in DUMMY.items()), encoding="utf-8-sig")
    assert g.load_credentials() == DUMMY

    class Denied:
        def open(self, req, timeout):
            raise HTTPError(req.full_url, 401, str(DUMMY), req.headers, None)

    monkeypatch.setattr(g, "build_opener", lambda handler: Denied())
    assert g.main(["status", "--json"]) == 1
    out, err = capsys.readouterr()
    assert json.loads(out)["errors"]["account"] == "HTTP 401"
    assert all(value not in out + err for value in DUMMY.values())


def test_duplicate_hash_jaccard_boundary_and_malformed_log(workspace):
    phrase = " ".join(f"word{i}" for i in range(20))
    write_log({"sha256": g.sha256("identical")}, {"text": phrase})
    with pytest.raises(g.GuardError, match="SHA-256"):
        g.check_duplicate("identical", g.LOG)
    near = " ! ".join(phrase.upper().split()[:17][::-1])
    with pytest.raises(g.GuardError, match="0.850"):
        g.check_duplicate(near + " word0", g.LOG)
    g.check_duplicate(" ".join(phrase.split()[:16]), g.LOG)
    g.LOG.write_text("{invalid\n", encoding="utf-8")
    with pytest.raises(g.GuardError):
        g.check_duplicate("unrelated", g.LOG)


def test_root_links():
    g.check_root_links("text", True)
    g.check_root_links("https://example.org", False)
    with pytest.raises(g.GuardError):
        g.check_root_links("see (HTTP://example.org)", True)


@pytest.mark.parametrize("phrase", [
    "I hope this finds you well", "game-changer", "revolutionary", "guaranteed yield",
    "FDIC", "token launch", "ICO", "100x", "risk-free backing", "custodial pool", "staking pool",
    "staking\nPOOL", "game‑changer",
])
def test_banned_terms_even_with_funding_id(phrase):
    with pytest.raises(g.GuardError):
        g.check_evidence_and_voice(phrase.swapcase(), "e" * 64)


@pytest.mark.parametrize("claim", [
    "We locked 1.25 ERG on Ergo Mainnet", "Live ERG is locked on mainnet",
    "Mainnet TVL is $1 million", "Real ERG settled on Mainnet", "The Mainnet vault is funded",
    "0.0000 ERG funded yet. But 5 ERG is locked on Mainnet.", "Mainnet locked 0.00001 ERG",
    "We’ve settled 60M nanoERG on mainnet", "Mainnet vault holds 1 ERG", "Mainnet has 25 ERG live",
    "We are settling ERG on Mainnet", "Mainnet TVL $5000 with 0 ERG in fees",
])
def test_funding_requires_evidence(claim):
    with pytest.raises(g.GuardError, match="funding"):
        g.check_evidence_and_voice(claim)
    with pytest.raises(g.GuardError):
        g.check_evidence_and_voice(claim, "yes")
    g.check_evidence_and_voice(claim, "a4" * 32)
    g.check_evidence_and_voice(claim, "https://explorer.ergoplatform.com/en/transactions/" + "b" * 64)


@pytest.mark.parametrize("copy", [
    "0.0000 ERG funded yet", "10 compiled Mainnet covenants, 0.0000 ERG funded yet",
    "Bitcoin Mainnet Block #980,061", "Ergo Testnet", "67/67 VM proofs",
    "Ergo Testnet settled 12 ERG. Compiled Mainnet covenants.", "Mainnet TVL: 0 ERG",
    "No ERG locked on Mainnet", "The Ergo VM checked a 0.000 ERG default claim.",
    "Cryptographic economics and Bitcoin", "We tested SPV settlement on Bitcoin Mainnet Block #980,061.",
])
def test_factual_copy_allowed(copy):
    g.check_evidence_and_voice(copy)


@pytest.mark.parametrize(("text", "override"), [
    ("x" * 281, "--allow-long"), ("https://example.org/", "--allow-root-link"), ("same", "--force-dup")
])
def test_opt_in_overrides_are_independent(workspace, text, override):
    write_log({"text": "same"})
    args = ["post", "--text", text]
    assert g.main(args) == 1
    assert g.main(args + [override]) == 0
    assert g.main(["post", "--text", "100X", override]) == 1


def test_complete_queue_lint_and_seed_ids(capsys):
    slots = {s["id"]: s for s in g.slots_in(g.read_json(g.QUEUE))}
    expected = sum(len(s["posts"]) for s in slots.values() if s.get("status") != "posted")
    assert g.main(["lint", "--queue", str(g.QUEUE), "--skip-media-check"]) == 0
    assert f"PASS {expected} posts" in capsys.readouterr().out
    assert [row["tweet_id"] for row in g.read_log(g.LOG)[:5]] == SEEDS
    assert slots["mars-reply-rescue"]["in_reply_to"] == SEEDS[-1]
    assert slots["thesis-reply-commands"]["in_reply_to"] == SEEDS[-2]
    assert [len(slots[name]["posts"]) for name in ("v15-zk-darkpool-launch", "v14-finney-btc-spv-launch")] == [3, 3]
    staged = slots["staged-human-signoff-replies"]
    assert all(p["status"] == g.STAGED for p in staged["posts"])


def test_lint_checks_files_and_duplicate_in_queue(workspace):
    media = workspace / "art.png"
    slot = {"id": "a", "posts": [{"text": "A root", "media": str(media)}, "Reply"]}
    write_queue([slot])
    assert g.main(["lint"]) == 1
    assert g.main(["lint", "--skip-media-check"]) == 0
    media.write_bytes(b"image")
    assert g.main(["lint"]) == 0
    write_queue([slot, {"id": "b", "posts": ["a ROOT!"]}])
    assert g.main(["lint"]) == 1
    write_queue([{"id": "a", "posts": ["https://example.org"]}])
    assert g.main(["lint", "--skip-media-check"]) == 1


def test_dry_runs_do_not_read_credentials_or_write(workspace, monkeypatch, capsys):
    monkeypatch.setattr(g, "load_credentials", lambda: pytest.fail("read credentials"))
    write_queue([{"id": "one", "in_reply_to": "11", "posts": ["first", "second"]}])
    before = g.QUEUE.read_bytes()
    clip = workspace / "clip.mp4"
    clip.write_bytes(b"sample")
    for args in [
        ["post", "--text", "Root", "--quote", "789", "--media", str(clip)],
        ["reply", "--reply-to", "123", "--text", "https://example.com/"],
        ["thread", "--file", "one"], ["run-slot", "--slot", "one"],
        ["profile", "--name", "Valun", "--description", "Peer", "--url", "https://example.org/"],
        ["upload-media", str(clip)], ["sync-log"],
    ]:
        assert g.main(args) == 0
        preview = json.loads(capsys.readouterr().out)
        assert preview["dry_run"]
        if "steps" in preview:
            first = preview["steps"][0]
            assert first["checks"]["weighted_length"] == g.x_weighted_length(first["payload"]["text"])
            if args[0] in ("thread", "run-slot"):
                assert first["payload"]["reply"]["in_reply_to_tweet_id"] == "11"
                assert preview["steps"][1]["payload"]["reply"]["in_reply_to_tweet_id"] == "<post-1>"
    assert g.QUEUE.read_bytes() == before
    assert not g.LOG.exists()


def test_staged_replies_independent_and_execution_blocked(workspace, capsys):
    write_queue([{"id": "staged", "status": g.STAGED, "posts": [
        {"target": "@a", "text": "@a question"}, {"target": "@b", "in_reply_to": "45", "text": "@b feedback"}
    ]}])
    assert g.main(["run-slot", "staged"]) == 0
    steps = json.loads(capsys.readouterr().out)["steps"]
    assert steps[1]["payload"]["reply"]["in_reply_to_tweet_id"] == "45"
    assert g.main(["run-slot", "staged", "--execute", "--force-dup"]) == 1
    assert not g.LOG.exists()


def test_preflight_stops_before_network(workspace):
    for posts in [["valid", "FDIC"], ["valid", "valid"], ["valid", {"text": "next", "media": "absent.png"}]]:
        write_queue([{"id": "test", "posts": posts}])
        assert g.main(["thread", "--slot", "test", "--execute"]) == 1
    write_queue([{"id": "test", "status": "scheduled", "scheduled_at": "2099-01-01T00:00:00+00:00", "posts": ["later"]}])
    assert g.main(["run-slot", "test", "--execute"]) == 1
    assert g.main(["profile", "--description", "revolutionary", "--execute"]) == 1
    assert not g.LOG.exists()


def mock_account(monkeypatch, calls, *, fail_at=None):
    def send(method, url, credentials=None, **options):
        assert credentials == DUMMY
        if url == g.X + "/users/me":
            assert method == "GET"
            return {"data": {"username": "BindValun", "id": "42"}}
        assert method == "POST"
        calls.append((url, options))
        if len(calls) == fail_at:
            raise g.APIError("HTTP 403")
        return {"data": {"id": str(100 + len(calls))}}

    monkeypatch.setattr(g, "request", send)


def test_chained_posts_media_and_durable_completion(workspace, monkeypatch):
    calls, waits, uploads = [], [], []
    mock_account(monkeypatch, calls)
    monkeypatch.setattr(g.time, "sleep", waits.append)
    clip = workspace / "clip.mp4"
    clip.write_bytes(b"video")

    def upload(path, credentials):
        assert credentials == DUMMY
        uploads.append(path)
        return str(500 + len(uploads))

    monkeypatch.setattr(g, "upload_media", upload)
    posts = [{"text": "one", "media": str(clip)}, "two https://example.org", {"text": "three", "media": str(clip)}]
    write_queue([{"id": "a", "status": "ready", "posts": posts}, {"id": "b", "posts": ["other"]}])
    argv = ["thread", "--queue", str(g.QUEUE), "--slot", "a", "--delay-sec", "2", "--execute"]
    assert g.main(argv) == 0
    assert waits == [2, 2] and uploads == [clip, clip]
    assert calls == [
        (g.X + "/tweets", {"payload": {"text": "one", "media": {"media_ids": ["501"]}}}),
        (g.X + "/tweets", {"payload": {"text": "two https://example.org", "reply": {"in_reply_to_tweet_id": "101"}}}),
        (g.X + "/tweets", {"payload": {"text": "three", "reply": {"in_reply_to_tweet_id": "102"},
                                       "media": {"media_ids": ["502"]}}}),
    ]
    first, untouched = g.read_json(g.QUEUE)["slots"]
    assert first["status"] == "posted"
    assert untouched == {"id": "b", "posts": ["other"]}
    log = g.read_log(g.LOG)
    assert first["tweet_ids"] == [row["tweet_id"] for row in log] == ["101", "102", "103"]
    assert all(row["campaign"] == "a" and row["sha256"] == g.sha256(row["text"]) for row in log)
    assert g.main(argv + ["--force-dup"]) == 1
    assert len(calls) == 3


def test_interrupted_thread_never_replays_root(workspace, monkeypatch):
    calls = []
    mock_account(monkeypatch, calls, fail_at=2)
    monkeypatch.setattr(g.time, "sleep", lambda _: None)
    write_queue([{"id": "rescue", "in_reply_to": "21", "posts": ["one", "two", "three"]}])
    args = ["run-slot", "rescue", "--execute"]
    assert g.main(args) == 1
    slot = g.read_json(g.QUEUE)["slots"][0]
    assert slot["status"] in ("posting", "partial")
    assert slot["tweet_ids"] == ["101"]
    assert [row["in_reply_to"] for row in g.read_log(g.LOG)] == ["21"]
    assert g.main(args + ["--force-dup"]) == 1
    assert len(calls) == 2


def test_single_post_profile_and_json_file(workspace, monkeypatch):
    calls = []
    mock_account(monkeypatch, calls)
    assert g.main(["reply", "--text", "demo", "--reply-to", "22", "--campaign", "fix", "--execute"]) == 0
    assert g.main(["post", "--text", "new", "--quote", "33", "--execute"]) == 0
    assert g.main(["profile", "--name", "Valun", "--description", "Builder", "--execute"]) == 0
    source = workspace / "custom.json"
    source.write_text('["original"]', encoding="utf-8")
    assert g.main(["thread", "--file", str(source), "--execute"]) == 0
    assert calls[0][1]["payload"]["reply"] == {"in_reply_to_tweet_id": "22"}
    assert calls[1][1]["payload"]["quote_tweet_id"] == "33"
    assert calls[2] == (g.PROFILE, {"form": {"name": "Valun", "description": "Builder"}})
    assert [row["campaign"] for row in g.read_log(g.LOG)] == ["fix", "manual", "custom"]
    assert g.main(["post", "--text", "demo", "--execute"]) == 1
    assert len(calls) == 4


def test_append_preserves_log_without_trailing_newline(workspace, monkeypatch):
    mock_account(monkeypatch, [])
    g.LOG.write_text('{"text":"old"}', encoding="utf-8")
    assert g.main(["post", "--text", "new", "--execute"]) == 0
    assert [r["text"] for r in g.read_log(g.LOG)] == ["old", "new"]


def test_secrets_never_reach_create_or_log(workspace, monkeypatch, capsys):
    calls = []
    mock_account(monkeypatch, calls)
    for command in (["post", "--text"], ["profile", "--description"]):
        assert g.main(command + [DUMMY["X_ACCESS_TOKEN_SECRET"], "--execute"]) == 1
    assert not calls and not g.LOG.exists()
    out, err = capsys.readouterr()
    assert all(value not in out + err for value in DUMMY.values())


def test_wrong_account_no_writes(workspace, monkeypatch):
    def wrong(method, *args, **kwargs):
        assert method == "GET"
        return {"data": {"username": "someone_else", "id": "123"}}

    monkeypatch.setattr(g, "request", wrong)
    assert g.main(["post", "--text", "Hello", "--execute"]) == 1
    assert not g.LOG.exists()


def test_migration_lookup_fails_closed_and_rechecks(workspace, monkeypatch):
    write_log(*[{"tweet_id": id_, "lookup_pending": True} for id_ in SEEDS])
    before = g.LOG.read_bytes()
    data = [{"id": id_, "author_id": "42", "text": f"test {id_}"} for id_ in SEEDS]
    data[0]["text"] = "published copy https://t.co/vid"
    data[0]["entities"] = {"urls": [{"url": "https://t.co/vid", "expanded_url": "https://x.com/u/status/123/video/1"}]}
    data[1]["author_id"] = "999"

    def lookup(method, url, credentials, query):
        assert credentials == DUMMY and method == "GET"
        if url == g.X + "/users/me":
            return {"data": {"username": g.ACCOUNT, "id": "42"}}
        assert url == g.X + "/tweets" and query["ids"] == ",".join(SEEDS)
        return {"data": data}

    monkeypatch.setattr(g, "request", lookup)
    args = ["post", "--text", "published copy", "--execute"]
    assert g.main(args) == 1
    assert before == g.LOG.read_bytes()
    data[1]["author_id"] = "42"
    assert g.main(args) == 1
    assert g.read_log(g.LOG)[0]["sha256"] == g.sha256("published copy")
    with pytest.raises(g.GuardError):
        g.check_duplicate(data[0]["text"], g.LOG)
    assert all("lookup_pending" not in row for row in g.read_log(g.LOG))


@pytest.mark.parametrize(("ext", "mime"), [(".jpg", "image/jpeg"), (".jpeg", "image/jpeg"), (".PNG", "image/png")])
def test_image_multipart(workspace, monkeypatch, ext, mime):
    file = workspace / ("asset" + ext)
    file.write_bytes(b"image")

    def upload(method, url, credentials, **options):
        assert (method, url, credentials) == ("POST", g.UPLOAD, DUMMY)
        assert options["upload"] == ({"media_category": "tweet_image"}, b"image", mime)
        return {"media_id_string": "23"}

    monkeypatch.setattr(g, "request", upload)
    assert g.upload_media(file, DUMMY) == "23"


@pytest.mark.parametrize("state", ["succeeded", "failed", None])
def test_video_chunks_and_async_processing(workspace, monkeypatch, state):
    calls, waits = [], []
    file = workspace / "clip.mp4"
    file.write_bytes(b"abcdefgh")
    monkeypatch.setattr(g, "CHUNK", 3)
    monkeypatch.setattr(g.time, "sleep", waits.append)

    def upload(method, url, credentials, **options):
        assert url == g.UPLOAD and credentials == DUMMY
        calls.append((method, options))
        if method == "GET":
            return {"processing_info": {"state": state}} if state else {}
        if options.get("form", {}).get("command") == "INIT":
            return {"media_id_string": "34"}
        if "upload" in options:
            return {}
        return {"processing_info": {"state": "pending", "check_after_secs": 3}}

    monkeypatch.setattr(g, "request", upload)
    if state != "succeeded":
        with pytest.raises(g.APIError):
            g.upload_media(file, DUMMY)
    else:
        assert g.upload_media(file, DUMMY) == "34"
    assert waits == [3]
    assert calls[0] == ("POST", {"form": {"command": "INIT", "media_type": "video/mp4",
                                         "media_category": "tweet_video", "total_bytes": 8}})
    for index, blob in enumerate([b"abc", b"def", b"gh"]):
        assert calls[index + 1] == ("POST", {"upload": ({"command": "APPEND", "media_id": "34",
                                                        "segment_index": index}, blob, "video/mp4")})
    assert calls[4] == ("POST", {"form": {"command": "FINALIZE", "media_id": "34"}})
    assert calls[5] == ("GET", {"query": {"command": "STATUS", "media_id": "34"}})


def test_radar_caps_filters_deduplicates_and_ranks(monkeypatch):
    calls = []

    def search(method, url, credentials, query):
        assert method == "GET" and url == g.X + "/tweets/search/recent"
        assert query["max_results"] == 10 and "next_token" not in query
        calls.append(query)
        return {
            "includes": {"users": [{"id": "1", "username": "dev", "public_metrics": {"followers_count": 50}},
                                   {"id": "2", "username": "ops", "public_metrics": {"followers_count": 1000}}]},
            "data": [{"id": str(i), "author_id": "2" if i == 1 else "1", "text": text,
                      "public_metrics": {"like_count": 300 if i == 2 else 0}}
                     for i, text in enumerate(["small", "reach", "popular", "MCAP", "buy $HYPE", "0xABCDEF77", "memecoin"])],
            "meta": {"next_token": "do-not-follow"},
        }

    monkeypatch.setattr(g, "request", search)
    rows = g.radar(DUMMY, ["agents", "agents", "wallets"], 10)
    assert len(calls) == 2
    assert [row["text"] for row in rows] == ["popular", "reach", "small"]


def test_status_json_isolates_public_endpoints_and_reports_partial_failures(workspace, monkeypatch, capsys):
    def get(method, url, credentials=None, query=None):
        assert method == "GET"
        if url.startswith(g.X):
            assert credentials == DUMMY
            if url.endswith("/users/me"):
                return {"data": {"id": "123", "username": g.ACCOUNT}}
            assert query["max_results"] == 10 and "public_metrics" in query["tweet.fields"]
            return {"data": [{"id": "1", "text": "check", "public_metrics": {"like_count": 20}}]}
        assert credentials is None
        if url.endswith("/health"):
            return {"ok": True, "inbound_envelopes": 7}
        if url.endswith("/bank/status"):
            return {"mainnet": {"mainnet_height": 1937788, "consensus": {"sources_reachable": 3}}}
        if url.endswith("/issues/29"):
            return {"comments": 19}
        if url.endswith("/issues/711"):
            raise g.APIError("HTTP 503")
        assert url == g.GH + "/fitzss/valun-core"
        return {"stargazers_count": 3, "forks_count": 4, "open_issues_count": 5}

    monkeypatch.setattr(g, "request", get)
    assert g.main(["status", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["errors"] == {"celaut-project/nodo#711": "HTTP 503"}
    assert report["BetterMoneyLabs/basis-tracker#29"] == 19
    assert report["bank"]["mainnet_height"] == 1937788 and report["bank"]["quorum"] == "3/3"
    assert report["github"]["stars"] == 3 and report["health"]["inbound_envelopes"] == 7
    assert report["tweets"][0]["public_metrics"]["like_count"] == 20 and report["mentions"]
    g.print_status(report)
    assert "3/3" in capsys.readouterr().out


def test_cold_audit_guardrails_block_wrong_anchor_stale_metrics_and_held_web_sync(workspace, monkeypatch, capsys):
    # 1) AI-agent / $0-cap thread must not route to #mainnet-live
    write_queue([{
        "id": "bad-anchor",
        "status": "ready",
        "posts": [
            {"text": "Lock Claude Code behind a $0 spend cap outside the model."},
            {"text": "Try uvx valun-core setup claude https://fitzss.github.io/valun-core/#mainnet-live"},
        ],
    }])
    assert g.main(["run-slot", "bad-anchor"]) == 1
    assert "#mainnet-live" in capsys.readouterr().err

    # 2) Stale 67/67 VM proof count is rejected in unpublished slots
    write_queue([{
        "id": "stale-vm",
        "status": "ready",
        "posts": [{"text": "Ergo L1 covenants passed 67/67 VM proofs."}],
    }])
    assert g.main(["run-slot", "stale-vm"]) == 1
    assert "Stale metric" in capsys.readouterr().err

    # 3) Clean AI-agent thread routing to root portal passes dry-run, and held_for_web_sync blocks --execute
    write_queue([{
        "id": "held-launch",
        "status": g.HELD_WEB_SYNC,
        "mainnet_funded_tx": "881ecf2a3ad51cb002b4c87c8ebe5bdb3c4d223225b3218430fcfca623d6796a",
        "posts": [
            {"text": "A real Bitcoin Taproot TX just cleared an Ergo Mainnet V17 dark bank with a 0-byte proof. 26 Mainnet TXs, 103/103 VM proofs."},
            {"text": "Install v0.9.0 ($0 cap outside the model):\nuvx valun-core setup claude\nuvx valun-core privacy demo\nhttps://fitzss.github.io/valun-core/"},
        ],
    }])
    assert g.main(["run-slot", "held-launch"]) == 0
    capsys.readouterr()
    assert g.main(["run-slot", "held-launch", "--execute"]) == 1
    assert "Session 2 web fixes" in capsys.readouterr().err
