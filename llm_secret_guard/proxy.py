"""llm-secret-guard: a local proxy in front of LLM APIs that stops secrets in outgoing requests.

Point an agent's base URL at it, e.g.
  ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic claude
  opencode: provider baseURL http://127.0.0.1:8787/u/<name>/v1
Modes: observe (log only) | block | redact | ask (hold until approved via http://127.0.0.1:8787/_guard/ or timeout -> block)
The local log never contains secret values or request bodies: class, location, score, salted fingerprint, timings.
"""
from __future__ import annotations

import argparse
import asyncio
import hmac
import io
import json
import os
import re
import secrets as pysecrets
import sys
import time
import uuid
import zlib

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web

from . import scan
from .model import Scorer, model_fingerprint
from .prefilter import Prefilter

DEFAULT_UPSTREAMS = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com",
    "chatgpt": "https://chatgpt.com/backend-api/codex",
    "gemini": "https://generativelanguage.googleapis.com",
    "openrouter": "https://openrouter.ai/api",
    "chutes": "https://llm.chutes.ai",
}
HOP = {"host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection", "te", "trailer",
       "upgrade", "content-encoding"}
CONF_DIR = os.path.expanduser(os.environ.get("LLM_GUARD_HOME", "~/.config/llm-secret-guard"))
FP_RE = re.compile(r"[0-9a-f]{12}")
DEFAULT_MAX_DECOMPRESSED_MB = 512
MSG_UNSCANNABLE = "llm-secret-guard: request body could not be scanned, not sent"
MSG_SCANNER_ERROR = "llm-secret-guard: scanner error, request not sent"
NO_MODEL_WARNING = (
    "llm-secret-guard: WARNING no model installed, running in pattern-only mode. Pattern-only mode over-blocks normal\n"
    "agent traffic (clean requests of common coding agents get flagged) and is NOT suitable for block mode.\n"
    "Install the model with `llm-secret-guard fetch-model`, and until then stay in observe mode (--mode observe).")


def cold_chars_warning(mode: str, cold_chars: int, sync_tail: int) -> str:
    return (
        f"llm-secret-guard: WARNING --cold-chars={cold_chars} is enabled in {mode} mode. When a request carries more than\n"
        f"{cold_chars} unseen characters, messages older than the last --sync-tail ({sync_tail}) are deferred to background\n"
        f"scanning and forwarded BEFORE scanning (a turn that adds more than {sync_tail} new messages, such as parallel tool\n"
        f"results, can bypass {mode} mode). Leave --cold-chars at 0 (the default) to scan all scannable unseen text before forwarding."
    )


class TooLarge(Exception):
    """A request body expanded beyond the decompression cap."""


class DuplicateJSONKeyError(ValueError):
    """A JSON object contained the same key more than once."""


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise DuplicateJSONKeyError("duplicate JSON object key")
        out[k] = v
    return out


def private_conf_dir():
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    try:
        os.chmod(CONF_DIR, 0o700)
    except OSError:
        pass


def load_salt():
    private_conf_dir()
    p = os.path.join(CONF_DIR, "salt")
    if not os.path.exists(p):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, pysecrets.token_bytes(16))
        os.close(fd)
    with open(p, "rb") as f:
        return f.read()


def load_allow():
    p = os.path.join(CONF_DIR, "allow.txt")
    if not os.path.exists(p):
        return set()
    with open(p, encoding="utf-8", errors="replace") as f:
        toks = (l.split()[0] for l in f if l.strip() and not l.startswith("#"))
        return {t for t in toks if FP_RE.fullmatch(t)}


def decompress(raw: bytes, enc: str, cap: int) -> bytes:
    """Decode a gzip or zstd request body, never producing more than `cap` bytes (TooLarge otherwise)."""
    if enc == "gzip":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(raw, cap + 1)
        if len(out) > cap or d.unconsumed_tail:
            raise TooLarge()
        return out + d.flush()
    import zstandard
    parts, n = [], 0
    with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw)) as r:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            n += len(chunk)
            if n > cap:
                raise TooLarge()
            parts.append(chunk)
    return b"".join(parts)


def parse_json_body(data: bytes):
    """JSON object/array from request bytes (tolerates a UTF-8 BOM and leading whitespace), else None.
    Raises DuplicateJSONKeyError if any JSON object repeats a key."""
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    data = data.lstrip()
    if data[:1] not in (b"{", b"["):
        return None
    try:
        return json.loads(data, object_pairs_hook=_no_duplicate_keys)
    except DuplicateJSONKeyError:
        raise
    except (ValueError, RecursionError):
        return None


class Guard:
    def __init__(self, a):
        self.mode = a.mode
        self.upstreams = dict(DEFAULT_UPSTREAMS)
        for u in a.upstream or []:
            k, v = u.split("=", 1)
            self.upstreams[k] = v.rstrip("/")
        scorer = Scorer(a.model, threads=a.threads) if a.model else None
        from_dir = a.model if a.model and os.path.exists(os.path.join(a.model, "prefilter.npz")) else None
        pre = Prefilter(os.path.join(from_dir, "prefilter.npz")) if from_dir and not a.no_prefilter else None
        self.model_ok = bool(scorer and scorer.ok)
        private_conf_dir()
        for old in ("scan-cache-model.jsonl", "scan-cache-rules.jsonl"):  # pre-0.2 caches hold unsalted SHA-256 keys
            try:
                os.unlink(os.path.join(CONF_DIR, old))
            except OSError:
                pass
        cache_path = os.path.join(CONF_DIR, scan.cache_filename(
            "m" + model_fingerprint(a.model) if self.model_ok else "", a.threshold))
        self.scanner = scan.Scanner(scorer, threshold=a.threshold, salt=load_salt(), allow_fps=load_allow(),
                                    cache_path=None if a.no_cache_file else cache_path, prefilter=pre)
        self.token = pysecrets.token_urlsafe(24)  # per-run token for POST /_guard/approve
        self.allow_unscannable = a.allow_unscannable
        self.max_decompressed = int(a.max_decompressed_mb * 1024 * 1024)
        self.scanner.explain = a.explain
        self.log_path = a.log or os.path.join(CONF_DIR, "guard.log.jsonl")
        self.ask_timeout = a.ask_timeout
        self.console = not a.quiet
        self.cold_chars = a.cold_chars
        self.inflight: set = set()
        self.sync_tail = a.sync_tail
        self.pending: dict[str, dict] = {}
        self.session: ClientSession | None = None
        # observe mode: scan off the request path in ONE background thread (only that thread touches the scanner),
        # bounded queue; a full queue skips the scan (counted), a scan error is logged, never affects the request.
        self.obs_pool = None
        self.obs_pending = 0
        self.obs_max = int(os.environ.get("LLM_GUARD_OBSERVE_QUEUE", "16"))
        if self.mode == "observe":
            from concurrent.futures import ThreadPoolExecutor
            self.obs_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="observe-scan")

    def log(self, **kw):
        kw = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "level": kw.pop("level", "info"),
              "app": "llm-secret-guard", **kw}
        scan.append_line(self.log_path, json.dumps(kw) + "\n")

    async def start(self, app):
        self.session = ClientSession(auto_decompress=False, timeout=ClientTimeout(total=None, sock_read=900),
                                     connector=TCPConnector(limit=64))

    async def stop(self, app):
        await self.session.close()

    def scan_history(self, rid, upstream, deferred, loop):
        """Background scan (own Scanner, shared model) of history the agent sent before the guard saw it; results are
        merged into the main cache on the event loop and logged. Nothing is blocked: it already left in earlier turns."""
        t = time.perf_counter()
        bg = scan.Scanner(self.scanner.scorer, threshold=self.scanner.threshold, salt=self.scanner.salt,
                          allow_fps=self.scanner.allow, prefilter=self.scanner.prefilter)
        found, entries = [], []
        try:
            for path, s in deferred:
                key = self.scanner.seg_key(s)
                hits = bg._scan_text(s)
                entries.append((key, hits))
                found += [{"location": f"{path}@{h[0]}", "class": h[2], "score": round(h[3], 3), "fp": h[5]} for h in hits
                          if h[5] not in self.scanner.allow]
        except Exception as e:  # the request is long gone; just release the in-flight markers
            err = type(e).__name__

            def failed():
                for _, s in deferred:
                    self.inflight.discard(self.scanner.seg_key(s))
                self.log(level="error", msg="history scan error", req_id=rid, upstream=upstream, error=err)
            loop.call_soon_threadsafe(failed)
            return
        ms = round(1000 * (time.perf_counter() - t), 1)

        def merge():
            for key, hits in entries:
                self.scanner.put(key, hits)
                self.inflight.discard(key)
            self.log(msg="history scan", req_id=rid, upstream=upstream, action="history-observed", segments=len(deferred),
                     guard_ms=ms, findings=found)
            if found and self.console:
                print(f"{time.strftime('%H:%M:%S')}  history scan: {len(found)} possible secret(s) in messages sent before "
                      f"the guard saw this conversation ({', '.join(sorted({f['class'] for f in found}))})", file=sys.stderr, flush=True)
        loop.call_soon_threadsafe(merge)

    def observe_scan(self, rid, name, rest, body_obj, t_recv, loop):
        t = time.perf_counter()
        try:
            findings, stats = self.scanner.scan(body_obj, cold_chars=0, tail=self.sync_tail)
            stats.pop("deferred", None)
            ms = round(1000 * (time.perf_counter() - t), 2)
            wait = round(1000 * (t - t_recv), 2)
            pub = [f.public() for f in findings]

            def done():
                self.obs_pending -= 1
                self.log(msg="request", req_id=rid, upstream=name, path="/" + rest, mode="observe",
                         action="observed" if pub else "forward", model=self.model_ok, findings=pub,
                         **{**stats, "guard_ms": 0.0, "scan_ms": ms, "queue_ms": wait})
                if self.console:
                    self.console_line("observed", ms, findings, stats, name)
        except Exception as e:  # never let a scan problem reach the agent
            err = type(e).__name__

            def done():
                self.obs_pending -= 1
                self.log(level="warn", msg="observe scan error", req_id=rid, upstream=name, path="/" + rest, error=err)
        loop.call_soon_threadsafe(done)

    def console_line(self, action, ms, findings, stats, upstream):
        """One human-readable line per scanned request on stderr (never values)."""
        ts = time.strftime("%H:%M:%S")
        kb = stats.get("new_chars", 0) / 1000
        if not findings:
            print(f"{ts}  \033[32m✓ forwarded\033[0m  {upstream:9} scanned {kb:6.1f} KB new text in {ms:7.1f} ms", file=sys.stderr, flush=True)
            return
        color = {"blocked": "31", "redacted": "33", "observed": "36", "approved": "32"}.get(action, "33")
        what = ", ".join(sorted({f.cls for f in findings}))
        print(f"{ts}  \033[1;{color}m✗ {action.upper()}\033[0m  {upstream:9} {len(findings)} secret(s): \033[1m{what}\033[0m"
              f"  in {ms:.1f} ms", file=sys.stderr, flush=True)
        for f in findings[:4]:
            where = f.path.replace("messages", "msg")
            print(f"           └ {f.cls}{(' (key ' + f.key + ')') if f.key else ''} at {where}, score {f.score:.2f}, "
                  f"fingerprint {f.fp[:8]}", file=sys.stderr, flush=True)

    def error_response(self, status, upstream, msg, code="secret_detected"):
        # shaped like the provider's own error so agents surface the message to the user
        if code == "secret_detected":
            status = int(os.environ.get("LLM_GUARD_BLOCK_STATUS", status))
        if upstream == "anthropic":
            etype = {400: "invalid_request_error", 403: "permission_error", 413: "request_too_large",
                     502: "api_error"}.get(status, "invalid_request_error")
            body = {"type": "error", "error": {"type": etype, "message": msg}}
        else:
            etype = "server_error" if status >= 500 else "invalid_request_error"
            body = {"error": {"message": msg, "type": etype, "code": code}}
        return web.json_response(body, status=status)

    def unscannable(self, rid, name, rest, reason, status=400):
        """Body of a model route that could not be scanned: warn; refuse unless --allow-unscannable (never in observe)."""
        refuse = self.mode != "observe" and not self.allow_unscannable
        self.log(level="warn", msg="unscannable body", req_id=rid, upstream=name, path="/" + rest, reason=reason,
                 action="refused" if refuse else "forwarded-unscanned")
        if self.console:
            print(f"{time.strftime('%H:%M:%S')}  \033[33m! unscannable body ({reason})\033[0m  {name}: "
                  f"{'refused' if refuse else 'forwarded unscanned'}", file=sys.stderr, flush=True)
        if refuse:
            return self.error_response(status, name, MSG_UNSCANNABLE, code="unscannable_body")
        return None

    async def handle(self, req: web.Request):
        rid = uuid.uuid4().hex[:12]
        name, rest = req.match_info["name"], req.match_info.get("rest", "")
        if name == "u":
            name, _, rest = rest.partition("/")
        base = self.upstreams.get(name)
        if not base:
            return web.json_response({"error": f"unknown upstream {name}"}, status=404)
        url = f"{base}/{rest}"
        if req.query_string:
            url += "?" + req.query_string
        try:
            raw = await req.read()
        except web.HTTPRequestEntityTooLarge:
            self.log(level="warn", msg="request too large", req_id=rid, upstream=name, path="/" + rest)
            return self.error_response(413, name, "llm-secret-guard: request body too large, not sent", code="request_too_large")
        t0 = time.perf_counter()
        body_obj, enc = None, req.headers.get("Content-Encoding", "").lower().strip()
        data, reason, too_large = raw, None, False
        if raw and enc in ("gzip", "zstd"):
            try:
                data = decompress(raw, enc, self.max_decompressed)
            except TooLarge:
                data, reason, too_large = None, "decompressed body over the size cap", True
            except Exception:
                data, reason = None, f"{enc} decode failed"
        elif raw and enc not in ("", "identity"):
            data, reason = None, f"unsupported content-encoding {enc[:20]}"
        findings, stats, action = [], {}, "forward"
        if data is not None:
            try:
                body_obj = parse_json_body(data)
            except DuplicateJSONKeyError:
                body_obj = None
                reason = "duplicate JSON object key"
            else:
                if body_obj is None and raw:
                    reason = "body is not a JSON object or array"
        if body_obj is None and raw:
            stats = {"unparsed": True, "bytes": len(raw)}
            blocked = self.unscannable(rid, name, rest, reason or "unknown", 413 if too_large else 400)
            if blocked is not None:
                return blocked
        if body_obj is not None and self.obs_pool is not None:
            if self.obs_pending < self.obs_max:
                self.obs_pending += 1
                loop = asyncio.get_running_loop()
                loop.run_in_executor(self.obs_pool, self.observe_scan, rid, name, rest, body_obj, t0, loop)
            else:
                self.log(level="warn", msg="observe scan skipped (queue full)", req_id=rid, upstream=name,
                         bytes=len(data or b""))
            body_obj = None  # nothing below may change or hold the request in observe mode
        if body_obj is not None:
            try:
                findings, stats = self.scanner.scan(body_obj, cold_chars=self.cold_chars, tail=self.sync_tail)
                deferred = stats.pop("deferred", None)
                if deferred:
                    keyed = [(p, s, self.scanner.seg_key(s)) for p, s in deferred]
                    todo = [(p, s) for p, s, k in keyed if k not in self.inflight]
                    stats["deferred_segments"] = len(deferred)
                    if todo:
                        self.inflight |= {k for _, _, k in keyed}
                        loop = asyncio.get_running_loop()
                        loop.run_in_executor(None, self.scan_history, rid, name, todo, loop)
            except Exception as e:  # never forward what could not be checked; class name only, no message, no body
                self.log(level="error", msg="scanner error", req_id=rid, upstream=name, path="/" + rest,
                         mode=self.mode, error=type(e).__name__)
                if self.console:
                    print(f"{time.strftime('%H:%M:%S')}  \033[1;31m! scanner error ({type(e).__name__})\033[0m  {name}: "
                          f"request not sent", file=sys.stderr, flush=True)
                return self.error_response(502, name, MSG_SCANNER_ERROR, code="scanner_error")
        send = raw
        headers = {k: v for k, v in req.headers.items() if k.lower() not in HOP}
        if findings:
            if self.mode == "block":
                action = "blocked"
            elif self.mode == "redact":
                if any(f.in_key for f in findings):
                    action = "blocked"
                else:
                    body_obj = scan.redact(body_obj, findings)
                    send = json.dumps(body_obj, ensure_ascii=False, separators=(",", ":")).encode()
                    action = "redacted"
            elif self.mode == "ask":
                pid = rid
                ev = asyncio.Event()
                self.pending[pid] = {"event": ev, "approved": False, "findings": [f.public() for f in findings],
                                     "upstream": name, "since": time.time()}
                self.log(level="warn", msg="waiting for approval", req_id=rid,
                         findings=[f.public() for f in findings], approve_url=f"/_guard/approve/{pid}")
                print(f"\n[llm-secret-guard] request {pid} holds {len(findings)} possible secret(s): " +
                      ", ".join(f"{f.cls}@{f.path}" for f in findings) +
                      f"\n  approve: curl -X POST -H 'X-Guard-Token: {self.token}' "
                      f"http://127.0.0.1:{self.port_of(req)}/_guard/approve/{pid}   (auto-block in {self.ask_timeout}s)",
                      file=sys.stderr, flush=True)
                try:
                    await asyncio.wait_for(ev.wait(), self.ask_timeout)
                except asyncio.TimeoutError:
                    pass
                ok = self.pending.pop(pid, {}).get("approved")
                action = "approved" if ok else "blocked"
            else:
                action = "observed"
        if self.obs_pool is not None and enc in ("gzip", "zstd") and data is not None:
            send = data
        elif body_obj is not None and send is raw and enc in ("gzip", "zstd"):
            send = data  # forward the decompressed body; the encoding header is dropped above
        elif send is raw and enc:
            headers["Content-Encoding"] = req.headers["Content-Encoding"]  # untouched body keeps its encoding
        scan_ms = round(1000 * (time.perf_counter() - t0), 2)
        if self.obs_pool is None:
            self.log(msg="request", req_id=rid, upstream=name, path="/" + rest, mode=self.mode, action=action,
                     guard_ms=scan_ms, model=self.model_ok, findings=[f.public() for f in findings], **stats)
        if self.console and body_obj is not None:
            self.console_line(action, scan_ms, findings, stats, name)
        if action == "blocked":
            kinds = sorted({f.cls for f in findings})
            where = "; ".join(f"{f.cls} in {f.path}" for f in findings[:5])
            return self.error_response(
                400, name, f"llm-secret-guard blocked this request before it left the machine: it contains what looks like "
                           f"a secret ({', '.join(kinds)}; {where}). Remove it from the conversation or the file, or allow "
                           f"this value with `llm-secret-guard allow {findings[0].fp}`. Request id {rid}.")
        headers["X-Guard-Ms"] = str(scan_ms)
        async with self.session.request(req.method, url, headers=headers, data=send if send else None,
                                        allow_redirects=False) as up:
            resp = web.StreamResponse(status=up.status, headers={k: v for k, v in up.headers.items()
                                                                 if k.lower() not in ("transfer-encoding", "connection",
                                                                                      "content-length", "keep-alive")})
            if "Content-Encoding" in up.headers:
                resp.headers["Content-Encoding"] = up.headers["Content-Encoding"]
            resp.headers["X-Llm-Secret-Guard"] = f"{action}; {scan_ms}ms"
            await resp.prepare(req)
            async for chunk in up.content.iter_any():
                await resp.write(chunk)
            await resp.write_eof()
            return resp

    @staticmethod
    def port_of(req):
        sock = req.transport.get_extra_info("sockname") if req.transport else None
        return sock[1] if sock else 0

    def local_only(self, req):
        """/_guard/ answers only to Host 127.0.0.1:<port> or localhost:<port> (DNS-rebinding defence)."""
        port = self.port_of(req)
        if req.headers.get("Host", "").lower() in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return None
        return web.json_response({"error": "forbidden: unexpected Host header"}, status=403)

    async def ui(self, req):
        bad = self.local_only(req)
        if bad:
            return bad
        rows = [{"id": k, **{kk: vv for kk, vv in v.items() if kk != "event"}} for k, v in self.pending.items()]
        return web.json_response({"mode": self.mode, "model": self.model_ok, "pending": rows})

    async def approve(self, req):
        bad = self.local_only(req)
        if bad:
            return bad
        tok = req.headers.get("X-Guard-Token") or req.query.get("token", "")
        if not hmac.compare_digest(tok.encode(), self.token.encode()):
            return web.json_response({"error": "forbidden: missing or wrong approval token"}, status=403)
        p = self.pending.get(req.match_info["pid"])
        if not p:
            return web.json_response({"error": "no such pending request"}, status=404)
        p["approved"] = True
        p["event"].set()
        return web.json_response({"approved": req.match_info["pid"]})


def build(argv=None):
    """Parse the options and build the aiohttp app. Returns (app, guard, args); main() runs it on 127.0.0.1."""
    ap = argparse.ArgumentParser(prog="llm-secret-guard")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--mode", choices=["observe", "block", "redact", "ask"], default="observe")
    ap.add_argument("--model", default=os.environ.get("LLM_GUARD_MODEL"))
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--upstream", action="append", help="name=https://host/base (repeatable)")
    ap.add_argument("--log")
    ap.add_argument("--ask-timeout", type=float, default=60)
    ap.add_argument("--no-cache-file", action="store_true", help="keep the scan cache in memory only")
    ap.add_argument("--no-prefilter", action="store_true", help="send every candidate to the model")
    ap.add_argument("--quiet", action="store_true", help="no per-request console line")
    ap.add_argument("--cold-chars", type=int, default=0,
                    help="opt-in background history deferral threshold in chars (default 0: scan all scannable unseen "
                         "text synchronously before forwarding; values > 0 defer messages older than --sync-tail when "
                         "unseen text exceeds this limit and weaken block/redact/ask)")
    ap.add_argument("--sync-tail", type=int, default=4,
                    help="number of trailing messages kept synchronous when --cold-chars > 0 (default %(default)s)")
    ap.add_argument("--allow-unscannable", action="store_true",
                    help="forward request bodies that cannot be scanned (not JSON, undecodable, too large) with a warning "
                         "instead of refusing them (block/redact/ask modes refuse by default; observe always forwards)")
    ap.add_argument("--max-decompressed-mb", type=float, default=DEFAULT_MAX_DECOMPRESSED_MB,
                    help="refuse (413) gzip/zstd request bodies that expand beyond this size (default %(default)s)")
    # local debugging only: stores 40 characters of context per finding in the log; hidden from --help on purpose
    ap.add_argument("--explain", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.cold_chars < 0:
        ap.error("--cold-chars must be >= 0")
    if a.sync_tail < 0:
        ap.error("--sync-tail must be >= 0")
    g = Guard(a)
    # auto_decompress=False: the guard decodes gzip/zstd itself, with a size cap (aiohttp would inflate without limit)
    app = web.Application(client_max_size=256 * 1024 * 1024, handler_args={"auto_decompress": False})
    app.on_startup.append(g.start)
    app.on_cleanup.append(g.stop)
    app.router.add_get("/_guard/", g.ui)
    app.router.add_post("/_guard/approve/{pid}", g.approve)
    app.router.add_route("*", "/{name}/{rest:.*}", g.handle)
    return app, g, a


def main(argv=None):
    app, g, a = build(argv)
    print(f"llm-secret-guard on http://127.0.0.1:{a.port} mode={a.mode} model={'yes' if g.model_ok else 'patterns only'} "
          f"log={g.log_path}", file=sys.stderr, flush=True)
    if not g.model_ok:
        print(NO_MODEL_WARNING, file=sys.stderr, flush=True)
    if g.mode != "observe" and g.cold_chars > 0:
        print(cold_chars_warning(g.mode, g.cold_chars, g.sync_tail), file=sys.stderr, flush=True)
    print(f"approval token for `ask` mode (header X-Guard-Token): {g.token}", file=sys.stderr, flush=True)
    web.run_app(app, host="127.0.0.1", port=a.port, print=None, access_log=None)


if __name__ == "__main__":
    main()
