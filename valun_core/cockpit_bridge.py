#!/usr/bin/env python3
"""Local Loopback Owner Cockpit Server & Zero-Custody `valun-proxy` Bridge (`cockpit_bridge.py`).

Pure Python 3.12+ standard library only (zero third-party dependencies).
Designed for standalone execution and direct drop-in wiring into
`valun_core/valun_cli.py` (`valun proxy start --cockpit`):

- Binds strictly to loopback (`127.0.0.1` / `localhost` / `::1`); refuses
  `0.0.0.0` or any non-loopback interface fail-closed.
- Enforces strict `Host` (anti-DNS-rebinding) and `Origin` (loopback-only)
  validation on every HTTP request.
- Serves `valun_owner_cockpit.html` with a strict zero-CDN, loopback-only
  `Content-Security-Policy` header and `Cache-Control: no-store`.
- Bridges `/health`, `/mcp`, `/rpc`, `/admin/policy`, and `/admin/import`
  transparently to a loopback `valun-proxy` without ever touching or storing
  the owner's signing key (`X-Valun-Owner-*` Schnorr headers pass through byte-exact).
- Optionally inspects the SQLite WAL `state_db` in read-only URI mode (`mode=ro`)
  and/or ingests `valun demo swarm --json` telemetry via `GET /cockpit/snapshot`.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping
from contextlib import ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.resources as pkg_resources
import json
import os
from pathlib import Path
import queue
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import quote, urlsplit
import webbrowser

from .runtime_proxy import (
    _check_http_request_framing,
    _find_duplicate_http_header,
    _is_client_disconnect_error,
    _is_loopback_host,
    _lingering_close_socket,
    _parse_strict_http_request,
    _prepare_strict_header_rejection,
    _validate_host_header,
    _validate_origin_header,
)

BRIDGE_SCHEMA = "valun-cockpit-bridge/1"
MAX_JSONRPC_BYTES = 65_536
MAX_ADMIN_IMPORT_BYTES = 1_048_576
COCKPIT_CSP = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "connect-src 'self' http://127.0.0.1:* http://localhost:*;"
)
VIEWER_CSP = (
    "default-src 'none'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "img-src data:; "
    "connect-src 'none';"
)

_FORWARDED_REQUEST_HEADERS: tuple[str, ...] = (
    "Content-Type",
    "Accept",
    "Mcp-Method",
    "Mcp-Name",
    "X-Valun-Owner-Timestamp",
    "X-Valun-Owner-Nonce",
    "X-Valun-Owner-Signature",
    "X-Valun-Admin-Token",
    "Authorization",
)


class CockpitBridgeError(ValueError):
    """Raised on configuration, loopback boundary, or telemetry validation errors."""

    def __init__(self, message: str, error_code: str = "E_COCKPIT_BRIDGE") -> None:
        super().__init__(message)
        self.error_code = error_code


is_loopback_host = _is_loopback_host
validate_host_header = _validate_host_header
validate_origin_header = _validate_origin_header


def format_loopback_http_url(host: str, port: int) -> str:
    """Format an `http://` loopback URL, preserving RFC 3986 brackets around IPv6 hosts."""
    clean = str(host).strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if ":" in clean:
        return f"http://[{clean}]:{int(port)}"
    return f"http://{clean}:{int(port)}"


def parse_loopback_proxy_url(proxy_url: str) -> tuple[str, int]:
    """Validate and extract `(host, port)` from a loopback `http://` proxy URL."""
    raw = proxy_url.strip().rstrip("/")
    parts = urlsplit(raw)
    if parts.scheme.lower() != "http":
        raise CockpitBridgeError("proxy_url must use http:// on loopback", error_code="E_NON_LOOPBACK_PROXY")
    if not parts.netloc or parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise CockpitBridgeError("proxy_url must not include credentials", error_code="E_NON_LOOPBACK_PROXY")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise CockpitBridgeError("proxy_url must not contain path, query, or fragment", error_code="E_NON_LOOPBACK_PROXY")
    hostname = parts.hostname or ""
    if not is_loopback_host(hostname):
        raise CockpitBridgeError(
            f"cockpit_bridge refuses non-loopback upstream proxy host {hostname!r}",
            error_code="E_NON_LOOPBACK_PROXY",
        )
    try:
        port = parts.port
    except ValueError as exc:
        raise CockpitBridgeError(f"invalid proxy_url port: {exc}", error_code="E_NON_LOOPBACK_PROXY") from exc
    if port is None or not (1 <= port <= 65535):
        raise CockpitBridgeError("proxy_url must specify an explicit TCP port 1..65535", error_code="E_NON_LOOPBACK_PROXY")
    return hostname, int(port)


def resolve_enclave_asset_path(
    filename: str,
    explicit_path: Path | str | None = None,
    *,
    required: bool = True,
    stack: ExitStack | None = None,
) -> Path | None:
    """Locate a packaged `enclave/` HTML asset via explicit path, `importlib.resources`, or repo fallback."""
    if explicit_path is not None:
        candidate = Path(explicit_path).resolve()
        if not candidate.is_file():
            raise CockpitBridgeError(f"enclave asset not found at {candidate}", error_code="E_HTML_NOT_FOUND")
        return candidate

    try:
        resource = pkg_resources.files("enclave").joinpath(filename)
        if resource.is_file():
            if stack is not None:
                return stack.enter_context(pkg_resources.as_file(resource))
            as_path = Path(str(resource))
            if as_path.is_file():
                return as_path
    except Exception:
        pass

    fallback = Path(__file__).resolve().parent.parent / "enclave" / filename
    if fallback.is_file():
        return fallback

    if required:
        raise CockpitBridgeError(f"unable to locate enclave/{filename}", error_code="E_HTML_NOT_FOUND")
    return None


def resolve_cockpit_html_path(explicit_path: Path | str | None = None) -> Path:
    """Locate `enclave/valun_owner_cockpit.html` from explicit path, installed wheel, or source checkout."""
    resolved = resolve_enclave_asset_path("valun_owner_cockpit.html", explicit_path, required=True)
    assert resolved is not None
    return resolved


def load_swarm_telemetry_json(path_or_raw: Path | str) -> dict[str, Any]:
    """Load and validate a `valun demo swarm --json` output file or raw JSON string."""
    if isinstance(path_or_raw, Path):
        raw_text = path_or_raw.read_text(encoding="utf-8")
    else:
        s = str(path_or_raw).strip()
        if s.startswith("{"):
            raw_text = s
        else:
            raw_text = Path(s).read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise CockpitBridgeError("swarm telemetry JSON root must be an object", error_code="E_TELEMETRY_FORMAT")
    return parsed


def read_readonly_sqlite_snapshot(state_db_path: Path | str) -> dict[str, Any] | None:
    """Read public policy, sub-warrant state, and recent audit events from `state_db` in read-only mode."""
    target = Path(state_db_path)
    if not target.is_file():
        return None
    uri = "file:" + quote(target.resolve().as_posix(), safe="/:") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        row = conn.execute(
            """
            SELECT passport_id, owner_pubkey, root_agent_pubkey, policy_json, state_json, updated_at
            FROM passport_current
            ORDER BY updated_at DESC
            LIMIT 1
            """
        ).fetchone()
        if row is None:
            return None
        passport_id, owner_pk, root_pk, policy_raw, state_raw, updated_at = row
        policy_obj = json.loads(str(policy_raw))
        state_obj = json.loads(str(state_raw))

        # Strip internal non-UI fields while keeping full public warrant & cap accounting
        public_state = {
            "state_seq": state_obj.get("state_seq", 0),
            "total_spent": state_obj.get("total_spent", 0),
            "reserved": state_obj.get("reserved", 0),
            "window_started_at": state_obj.get("window_started_at", 0),
            "window_spent": state_obj.get("window_spent", 0),
            "local_frozen": state_obj.get("local_frozen", False),
            "warrants": state_obj.get("warrants", []),
            "notes_count": len(state_obj.get("notes", [])),
            "updated_at": updated_at,
        }
        audit_rows = conn.execute(
            """
            SELECT event_type, state_seq, payload_json, created_at
            FROM audit_log
            WHERE passport_id = ?
            ORDER BY id DESC
            LIMIT 25
            """,
            (passport_id,),
        ).fetchall()
        events = [
            {
                "event_type": str(r[0]),
                "state_seq": int(r[1]),
                "payload": json.loads(str(r[2])),
                "created_at": int(r[3]),
            }
            for r in audit_rows
        ]
        return {
            "passport_id": str(passport_id),
            "owner_pubkey": str(owner_pk),
            "root_agent_pubkey": str(root_pk),
            "policy": policy_obj,
            "state": public_state,
            "recent_events": events,
        }
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def _close_streams_bounded(*streams: Any, timeout: float = 0.25) -> None:
    threads: list[threading.Thread] = []
    for stream in streams:
        if stream is None:
            continue

        def _close(s: Any = stream) -> None:
            try:
                s.close()
            except Exception:
                pass

        t = threading.Thread(target=_close, daemon=True)
        t.start()
        threads.append(t)
    deadline = time.monotonic() + timeout
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()))


def _read_stream_bounded(stream: Any, *, timeout: float = 0.25, max_chars: int = 8192) -> str:
    if stream is None:
        return ""
    out: list[str] = []
    def _read() -> None:
        try:
            out.append(str(stream.read(max_chars) or ""))
        except Exception:
            pass
    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return out[0] if out else ""


class SpawnedValunProxy:
    """Managed child `valun-proxy` process with deterministic cross-platform teardown."""

    def __init__(
        self,
        *,
        passport_path: Path | str,
        seal_key_path: Path | str,
        state_db_path: Path | str,
        repo_root: Path | str | None = None,
        admin_token_file: Path | str | None = None,
        save_on_exit: bool = True,
        ready_timeout_sec: float = 20.0,
    ) -> None:
        self.proc: subprocess.Popen[str] | None = None
        resolved_root = (
            Path(repo_root).resolve()
            if repo_root is not None
            else (
                Path(os.environ["VALUN_REPO_ROOT"]).resolve()
                if os.environ.get("VALUN_REPO_ROOT", "").strip()
                else Path(__file__).resolve().parent.parent
            )
        )
        argv = [
            "--passport", str(Path(passport_path).resolve()),
            "--seal-key", str(Path(seal_key_path).resolve()),
            "--state-db", str(Path(state_db_path).resolve()),
            "--transport", "http",
            "--host", "127.0.0.1",
            "--port", "0",
        ]
        argv.append("--save-on-exit" if save_on_exit else "--no-save-on-exit")
        if admin_token_file is not None:
            argv.extend(["--admin-token-file", str(Path(admin_token_file).resolve())])

        bootstrap = (
            f"import sys; sys.path.insert(0, {str(resolved_root)!r}); "
            f"from valun_core.runtime_proxy import main; "
            f"raise SystemExit(main({argv!r}))"
        )
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", bootstrap],
            cwd=str(resolved_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
            creationflags=creationflags,
        )
        try:
            stdout = self.proc.stdout
            if stdout is None:
                raise RuntimeError("valun-proxy stdout pipe unavailable")
            line_queue: queue.Queue[str | None] = queue.Queue()

            def _reader() -> None:
                try:
                    while True:
                        ln = stdout.readline()
                        if not ln:
                            line_queue.put(None)
                            return
                        line_queue.put(ln)
                        if ln.strip():
                            return
                except Exception:
                    line_queue.put(None)

            threading.Thread(target=_reader, name="cockpit-proxy-ready", daemon=True).start()
            ready_line = ""
            eof_seen = False
            deadline = time.monotonic() + max(0.05, float(ready_timeout_sec))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    item = line_queue.get(timeout=min(0.05, remaining))
                except queue.Empty:
                    if self.proc.poll() is not None:
                        break
                    continue
                if item is None:
                    eof_seen = True
                    break
                if item.strip():
                    ready_line = item.strip()
                    break
            if not ready_line:
                if self.proc.poll() is not None or eof_seen:
                    err = _read_stream_bounded(self.proc.stderr, timeout=min(0.2, max(0.02, float(ready_timeout_sec)))) if self.proc.poll() is not None else ""
                    raise RuntimeError(f"valun-proxy exited early ({self.proc.returncode}): {err}")
                raise RuntimeError("timed out waiting for valun-proxy ready line")
            info = json.loads(ready_line)
            if not isinstance(info, dict):
                raise RuntimeError("malformed valun-proxy readiness payload")
            self.host = str(info["host"])
            self.port = int(info["port"])
            if not self.host or not (1 <= self.port <= 65535):
                raise RuntimeError("malformed valun-proxy host/port in readiness payload")
            self.base_url = format_loopback_http_url(self.host, self.port)
            self.passport_id = str(info["passport_id"])
            self.root_agent_pubkey = str(info["root_agent_pubkey"])
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            if proc.poll() is None:
                try:
                    if os.name == "nt":
                        proc.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        proc.send_signal(signal.SIGTERM)
                    proc.wait(timeout=8.0)
                except Exception:
                    if os.name == "nt":
                        tk_ok = False
                        try:
                            tk_res = subprocess.run(
                                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                check=False,
                                timeout=5.0,
                            )
                            tk_ok = tk_res.returncode == 0
                        except (OSError, subprocess.SubprocessError):
                            tk_ok = False
                        if not tk_ok:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                    else:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    try:
                        proc.wait(timeout=5.0)
                    except Exception:
                        if proc.poll() is None:
                            try:
                                proc.kill()
                                proc.wait(timeout=5.0)
                            except Exception:
                                pass
        finally:
            _close_streams_bounded(proc.stdout, proc.stderr)

    def __enter__(self) -> SpawnedValunProxy:
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()


class CockpitBridgeServer(ThreadingHTTPServer):
    """Strict loopback HTTP server hosting `valun_owner_cockpit.html` and bridging `valun-proxy`."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        html_path: Path | str | None = None,
        viewer_html_path: Path | str | None = None,
        proxy_url: str | None = None,
        state_db_path: Path | str | None = None,
        swarm_telemetry: dict[str, Any] | None = None,
        allowed_origins: Iterable[str] | None = None,
    ) -> None:
        if not is_loopback_host(host):
            raise CockpitBridgeError(
                f"cockpit_bridge refuses non-loopback bind host {host!r}",
                error_code="E_NON_LOOPBACK_HOST",
            )
        bind_host = host.strip()
        if bind_host.startswith("[") and bind_host.endswith("]"):
            bind_host = bind_host[1:-1]
        self.address_family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
        self._asset_stack = ExitStack()
        try:
            resolved_html = resolve_enclave_asset_path(
                "valun_owner_cockpit.html", html_path, required=True, stack=self._asset_stack
            )
            assert resolved_html is not None
            self.html_path = resolved_html
            if viewer_html_path is not None:
                self.viewer_html_path = resolve_enclave_asset_path(
                    "valun_proof_viewer.html", viewer_html_path, required=True, stack=self._asset_stack
                )
            else:
                self.viewer_html_path = resolve_enclave_asset_path(
                    "valun_proof_viewer.html", None, required=False, stack=self._asset_stack
                )
            viewer_dir = self.viewer_html_path.parent if self.viewer_html_path is not None else None
            sib_nipopow = (viewer_dir / "nipopow_verifier.mjs") if viewer_dir is not None else None
            self.nipopow_mjs_path = (
                sib_nipopow
                if (sib_nipopow is not None and sib_nipopow.is_file())
                else resolve_enclave_asset_path(
                    "nipopow_verifier.mjs", None, required=False, stack=self._asset_stack
                )
            )
            sib_attest = (viewer_dir / "verify_attestation_browser.js") if viewer_dir is not None else None
            self.verify_attestation_js_path = (
                sib_attest
                if (sib_attest is not None and sib_attest.is_file())
                else resolve_enclave_asset_path(
                    "verify_attestation_browser.js", None, required=False, stack=self._asset_stack
                )
            )
            self.upstream: tuple[str, int] | None = parse_loopback_proxy_url(proxy_url) if proxy_url else None
            self.proxy_url = (
                format_loopback_http_url(self.upstream[0], self.upstream[1]) if self.upstream else None
            )
            self.state_db_path = Path(state_db_path).resolve() if state_db_path else None
            self.swarm_telemetry = dict(swarm_telemetry) if isinstance(swarm_telemetry, dict) else None
            self.allowed_origins = frozenset(str(o).strip() for o in (allowed_origins or ()) if str(o).strip())
            self._thread: threading.Thread | None = None

            super().__init__((bind_host, port), _make_bridge_handler(self))
        except BaseException:
            self._asset_stack.close()
            raise

    @property
    def host(self) -> str:
        return str(self.server_address[0])

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return format_loopback_http_url(self.host, self.port)

    def start_background(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        try:
            thread = self._thread
            if thread is not None:
                if thread.is_alive():
                    self.shutdown()
                thread.join(timeout=5.0)
                self._thread = None
            self.server_close()
        finally:
            self._asset_stack.close()

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc, _ = sys.exc_info()
        if exc is not None and _is_client_disconnect_error(exc):
            return
        super().handle_error(request, client_address)


def _make_bridge_handler(server_ref: CockpitBridgeServer) -> type[BaseHTTPRequestHandler]:
    _POST_PROXY_PATHS = frozenset({"/mcp", "/rpc", "/admin/policy", "/admin/import"})

    class BridgeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        _body_consumed: bool = False
        _has_body_framing: bool = False

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def parse_request(self) -> bool:
            self._body_consumed = False
            self._has_body_framing = False
            ok, bad_reason = _parse_strict_http_request(self, super().parse_request)
            if not ok:
                if bad_reason is not None:
                    self._has_body_framing = True
                    _prepare_strict_header_rejection(self)
                    self._reject_bad_header(bad_reason)
                return False
            if self.headers is not None and hasattr(self.headers, "get_all"):
                te_present = bool(self.headers.get_all("Transfer-Encoding"))
                cl_vals = self.headers.get_all("Content-Length") or []
                cl_nonzero = len(cl_vals) > 1 or any(v.strip() != "0" for v in cl_vals)
                self._has_body_framing = te_present or cl_nonzero
            return True

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            self.close_connection = True
            try:
                super().send_error(code, message, explain)
            except OSError as exc:
                if _is_client_disconnect_error(exc):
                    return
                raise
            if getattr(self, "_has_body_framing", False) and not getattr(self, "_body_consumed", False):
                _lingering_close_socket(self.connection, timeout_sec=0.05)

        def finish(self) -> None:
            try:
                super().finish()
            except OSError as exc:
                if _is_client_disconnect_error(exc):
                    return
                raise

        def _send_bytes(
            self,
            status: int,
            raw: bytes,
            *,
            content_type: str,
            csp: str | None = None,
            extra_headers: Mapping[str, str] | None = None,
        ) -> None:
            unread_framing = getattr(self, "_has_body_framing", False) and not getattr(self, "_body_consumed", False)
            if status >= 400 or unread_framing:
                self.close_connection = True
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Valun-Cockpit-Bridge", "1")
                if csp:
                    self.send_header("Content-Security-Policy", csp)
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()
            except OSError as exc:
                self.close_connection = True
                if _is_client_disconnect_error(exc):
                    return
                raise
            if self.close_connection and unread_framing:
                _lingering_close_socket(self.connection, timeout_sec=0.15 if status == 413 else 0.05)

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            extra_headers: Mapping[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self._send_bytes(status, raw, content_type="application/json", extra_headers=extra_headers)

        def _reject_bad_header(self, message: str) -> None:
            self.close_connection = True
            self._send_json(400, {"ok": False, "error_code": "E_INVALID_REQUEST", "message": message})

        def _check_origin_and_host(self) -> bool:
            dup_hdr = _find_duplicate_http_header(self.headers)
            if dup_hdr is not None:
                self._reject_bad_header(f"duplicate HTTP header: {dup_hdr}")
                return False
            ok_frame, frame_reason, has_framing = _check_http_request_framing(self.headers, method=self.command)
            self._has_body_framing = self._has_body_framing or has_framing
            if not ok_frame:
                assert frame_reason is not None
                self._reject_bad_header(frame_reason)
                return False
            host_vals = self.headers.get_all("Host") or []
            is_http11 = str(getattr(self, "request_version", "HTTP/1.1")).upper() == "HTTP/1.1"
            if is_http11 and len(host_vals) == 0:
                self._reject_bad_header("missing required HTTP header: Host")
                return False
            host_hdr = host_vals[0] if host_vals else None
            if host_hdr is not None and not validate_host_header(host_hdr):
                self.close_connection = True
                self._send_json(403, {"ok": False, "error_code": "E_HOST_FORBIDDEN"})
                return False
            origin_vals = self.headers.get_all("Origin") or []
            origin_hdr = origin_vals[0] if origin_vals else None
            if origin_hdr is not None and not validate_origin_header(
                origin_hdr, allowed_origins=server_ref.allowed_origins
            ):
                self.close_connection = True
                self._send_json(403, {"ok": False, "error_code": "E_ORIGIN_FORBIDDEN"})
                return False
            return True

        def _read_bounded_body(self, max_bytes: int) -> tuple[bytes | None, int, str | None, str | None]:
            if self.headers.get_all("Transfer-Encoding"):
                self.close_connection = True
                return None, 400, "E_INVALID_REQUEST", "chunked transfer encoding is forbidden"
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                self.close_connection = True
                return None, 400, "E_INVALID_REQUEST", "duplicate Content-Length header"
            if len(cl_vals) == 0:
                self.close_connection = True
                return None, 400, "E_INVALID_REQUEST", "Content-Length header is required"
            cl_s = cl_vals[0].strip()
            if not cl_s or len(cl_s) > 20 or not cl_s.isascii() or not cl_s.isdigit():
                self.close_connection = True
                return None, 400, "E_INVALID_REQUEST", "invalid Content-Length header"
            cl = int(cl_s, 10)
            if cl > max_bytes:
                self.close_connection = True
                return None, 413, "E_REQUEST_TOO_LARGE", f"request exceeds {max_bytes}B ceiling"
            try:
                body = self.rfile.read(cl) if cl > 0 else b""
            except OSError as exc:
                self.close_connection = True
                if _is_client_disconnect_error(exc):
                    return None, 400, "E_PARSE_ERROR", "connection closed while reading request body"
                raise
            if len(body) != cl:
                self.close_connection = True
                return None, 400, "E_PARSE_ERROR", "truncated request body"
            self._body_consumed = True
            return body, 200, None, None

        def _forward_to_proxy(self, method: str, path: str, body: bytes | None = None) -> None:
            if server_ref.upstream is None:
                self._send_json(503, {"ok": False, "error_code": "E_PROXY_NOT_CONFIGURED"})
                return
            up_host, up_port = server_ref.upstream
            fwd_headers: dict[str, str] = {"Connection": "close"}
            if body is not None:
                fwd_headers["Content-Length"] = str(len(body))
            for h_name in _FORWARDED_REQUEST_HEADERS:
                val = self.headers.get(h_name)
                if val is not None:
                    fwd_headers[h_name] = val
            conn = http.client.HTTPConnection(up_host, up_port, timeout=20.0)
            try:
                conn.request(method, path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_bytes = resp.read()
                ctype = resp.getheader("Content-Type") or "application/json"
                self._send_bytes(resp.status, resp_bytes, content_type=ctype)
            except OSError as exc:
                self._send_json(502, {"ok": False, "error_code": "E_UPSTREAM_UNREACHABLE", "message": str(exc)})
            finally:
                conn.close()

        def do_GET(self) -> None:
            if not self._check_origin_and_host():
                return
            clean_path = urlsplit(self.path).path

            if clean_path in ("/", "/valun_owner_cockpit.html"):
                raw_html = server_ref.html_path.read_bytes()
                self._send_bytes(200, raw_html, content_type="text/html; charset=utf-8", csp=COCKPIT_CSP)
                return

            if clean_path in ("/valun_proof_viewer.html", "/enclave/valun_proof_viewer.html"):
                if server_ref.viewer_html_path and server_ref.viewer_html_path.is_file():
                    self._send_bytes(
                        200,
                        server_ref.viewer_html_path.read_bytes(),
                        content_type="text/html; charset=utf-8",
                        csp=VIEWER_CSP,
                    )
                    return
                self._send_json(404, {"ok": False, "error_code": "E_VIEWER_NOT_MOUNTED"})
                return

            if clean_path in ("/nipopow_verifier.mjs", "/enclave/nipopow_verifier.mjs"):
                if server_ref.nipopow_mjs_path and server_ref.nipopow_mjs_path.is_file():
                    self._send_bytes(
                        200,
                        server_ref.nipopow_mjs_path.read_bytes(),
                        content_type="text/javascript; charset=utf-8",
                        csp=VIEWER_CSP,
                    )
                    return
                self._send_json(404, {"ok": False, "error_code": "E_VIEWER_NOT_MOUNTED"})
                return

            if clean_path in ("/verify_attestation_browser.js", "/enclave/verify_attestation_browser.js"):
                if server_ref.verify_attestation_js_path and server_ref.verify_attestation_js_path.is_file():
                    self._send_bytes(
                        200,
                        server_ref.verify_attestation_js_path.read_bytes(),
                        content_type="text/javascript; charset=utf-8",
                        csp=VIEWER_CSP,
                    )
                    return
                self._send_json(404, {"ok": False, "error_code": "E_VIEWER_NOT_MOUNTED"})
                return

            if clean_path == "/health":
                if server_ref.upstream is not None:
                    self._forward_to_proxy("GET", "/health")
                    return
                if server_ref.swarm_telemetry is not None:
                    pp = server_ref.swarm_telemetry.get("passport") or {}
                    root_cap = int(pp.get("root_cap_sats") or pp.get("root_cap") or 0)
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "schema": BRIDGE_SCHEMA,
                            "mode": "swarm_replay",
                            "passport_id": str(pp.get("passport_id") or "swarm-replay-passport"),
                            "root_agent_pubkey": str(pp.get("root_agent_pubkey") or ""),
                            "status": "active",
                            "policy_seq": int(pp.get("policy_seq") or 1),
                            "state_seq": int(pp.get("state_seq") or 1),
                            "unit": str(pp.get("unit") or "SATS"),
                            "remaining": root_cap,
                            "total_spent": 0,
                            "reserved": 0,
                        },
                    )
                    return
                self._send_json(503, {"ok": False, "error_code": "E_PROXY_NOT_CONFIGURED"})
                return

            if clean_path == "/cockpit/snapshot":
                db_snap = (
                    read_readonly_sqlite_snapshot(server_ref.state_db_path)
                    if server_ref.state_db_path is not None
                    else None
                )
                payload: dict[str, Any] = {
                    "ok": True,
                    "schema": BRIDGE_SCHEMA,
                    "proxy_live": server_ref.upstream is not None,
                    "swarm_telemetry": server_ref.swarm_telemetry,
                }
                if db_snap is not None:
                    payload.update(db_snap)
                self._send_json(200, payload)
                return

            if clean_path in _POST_PROXY_PATHS:
                self._send_json(405, {"ok": False, "error_code": "E_METHOD_NOT_ALLOWED"}, extra_headers={"Allow": "POST"})
                return

            self._send_json(404, {"ok": False, "error_code": "E_NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._check_origin_and_host():
                return
            clean_path = urlsplit(self.path).path
            if clean_path in (
                "/",
                "/valun_owner_cockpit.html",
                "/valun_proof_viewer.html",
                "/enclave/valun_proof_viewer.html",
                "/nipopow_verifier.mjs",
                "/enclave/nipopow_verifier.mjs",
                "/verify_attestation_browser.js",
                "/enclave/verify_attestation_browser.js",
                "/health",
                "/cockpit/snapshot",
            ):
                self._send_json(405, {"ok": False, "error_code": "E_METHOD_NOT_ALLOWED"}, extra_headers={"Allow": "GET"})
                return
            if clean_path in _POST_PROXY_PATHS:
                limit = MAX_ADMIN_IMPORT_BYTES if clean_path == "/admin/import" else MAX_JSONRPC_BYTES
                body, http_status, err_code, err_msg = self._read_bounded_body(limit)
                if body is None:
                    self._send_json(http_status, {"ok": False, "error_code": err_code, "message": err_msg})
                    return
                self._forward_to_proxy("POST", clean_path, body=body)
                return
            self.close_connection = True
            self._send_json(404, {"ok": False, "error_code": "E_NOT_FOUND"})

        def _reject_method(self) -> None:
            if not self._check_origin_and_host():
                return
            self.close_connection = True
            self._send_json(
                405,
                {"ok": False, "error_code": "E_METHOD_NOT_ALLOWED"},
                extra_headers={"Allow": "GET, POST"},
            )

        def do_OPTIONS(self) -> None:
            self._reject_method()

        def do_PUT(self) -> None:
            self._reject_method()

        def do_DELETE(self) -> None:
            self._reject_method()

        def do_PATCH(self) -> None:
            self._reject_method()

        def do_HEAD(self) -> None:
            self._reject_method()

    return BridgeHandler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cockpit_bridge",
        description="Serve Valun Owner Cockpit strictly on loopback and bridge to valun-proxy or swarm telemetry.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=0, help="Loopback bind port (0 = ephemeral)")
    parser.add_argument("--html", default=None, help="Optional path to valun_owner_cockpit.html")
    parser.add_argument("--viewer-html", default=None, help="Optional path to valun_proof_viewer.html")
    parser.add_argument("--proxy-url", default=None, help="Existing loopback valun-proxy URL (e.g. http://127.0.0.1:8787)")
    parser.add_argument("--passport", default=None, help="Optional .valun passport to spawn a managed valun-proxy")
    parser.add_argument("--seal-key", default=None, help="PQ hybrid seal key file (used with --passport)")
    parser.add_argument("--state-db", default=None, help="SQLite WAL state DB path (for managed proxy or read-only snapshot)")
    parser.add_argument("--repo-root", default=None, help="Optional valun-core repo root when spawning valun-proxy")
    parser.add_argument("--admin-token-file", default=None, help="Optional admin token file when spawning valun-proxy")
    parser.add_argument(
        "--save-on-exit",
        dest="save_on_exit",
        action="store_true",
        default=True,
        help="Re-seal updated .valun passport on clean exit (default: enabled)",
    )
    parser.add_argument(
        "--no-save-on-exit",
        dest="save_on_exit",
        action="store_false",
        help="Disable automatic re-sealing of updated .valun passport (opt-out)",
    )
    parser.add_argument("--swarm-json", default=None, help="Optional `valun demo swarm --json` file to preload")
    parser.add_argument("--open-browser", action="store_true", help="Open cockpit URL in local browser on startup")
    parser.add_argument("--duration-sec", type=float, default=None, help="Optional auto-stop duration in seconds")
    args = parser.parse_args(argv)

    if args.passport and (not args.seal_key or not args.state_db):
        parser.error("--passport requires both --seal-key and --state-db")
    if args.passport and args.proxy_url:
        parser.error("specify either --proxy-url or --passport (not both)")

    spawned_proxy: SpawnedValunProxy | None = None
    bridge: CockpitBridgeServer | None = None

    try:
        try:
            swarm_data = load_swarm_telemetry_json(args.swarm_json) if args.swarm_json else None
            effective_proxy_url = args.proxy_url
            if args.passport:
                spawned_proxy = SpawnedValunProxy(
                    passport_path=args.passport,
                    seal_key_path=args.seal_key,
                    state_db_path=args.state_db,
                    repo_root=args.repo_root,
                    admin_token_file=args.admin_token_file,
                    save_on_exit=args.save_on_exit,
                )
                effective_proxy_url = spawned_proxy.base_url

            bridge = CockpitBridgeServer(
                host=args.host,
                port=args.port,
                html_path=args.html,
                viewer_html_path=args.viewer_html,
                proxy_url=effective_proxy_url,
                state_db_path=args.state_db,
                swarm_telemetry=swarm_data,
            )
        except CockpitBridgeError as exc:
            sys.stderr.write(json.dumps({"ok": False, "error_code": exc.error_code, "message": str(exc)}) + "\n")
            sys.stderr.flush()
            return 2
        except OSError as exc:
            sys.stderr.write(json.dumps({"ok": False, "error_code": "E_BIND_FAILED", "message": str(exc)}) + "\n")
            sys.stderr.flush()
            return 2

        stop_event = threading.Event()

        def _handle_sig(_signum: int, _frame: Any) -> None:
            stop_event.set()

        sigs = [signal.SIGINT, signal.SIGTERM]
        if hasattr(signal, "SIGBREAK"):
            sigs.append(signal.SIGBREAK)
        for sig in sigs:
            try:
                signal.signal(sig, _handle_sig)
            except (ValueError, OSError):
                pass

        bridge.start_background()
        ready = {
            "ready": True,
            "schema": BRIDGE_SCHEMA,
            "host": bridge.host,
            "port": bridge.port,
            "cockpit_url": bridge.url,
            "proxy_url": bridge.proxy_url,
            "has_swarm_telemetry": swarm_data is not None,
        }
        sys.stdout.write(json.dumps(ready, sort_keys=True, separators=(",", ":")) + "\n")
        sys.stdout.flush()

        if args.open_browser:
            webbrowser.open(bridge.url)

        if args.duration_sec is not None:
            stop_event.wait(timeout=max(0.0, float(args.duration_sec)))
        else:
            while not stop_event.is_set():
                stop_event.wait(timeout=0.4)
        return 0
    finally:
        try:
            if bridge is not None:
                bridge.stop()
        finally:
            if spawned_proxy is not None:
                spawned_proxy.stop()


if __name__ == "__main__":
    raise SystemExit(main())
