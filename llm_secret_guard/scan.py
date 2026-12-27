"""Request scanner: pulls the text segments out of an LLM API request body, scans only segments it has not seen
before (agents resend the whole conversation every turn), and returns findings without ever keeping secret values.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from collections import OrderedDict
from dataclasses import dataclass

from . import detect

import re
KEY_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.\-]{1,60})[\"']?\s*(?:=>|:=|=|:)\s*[\"']?$")
KNOWN_FORMAT_FLOOR = 1.0  # floor for unambiguous non-placeholder exact key formats (set 0.0 to disable)
CACHE_FORMAT = "v3"  # bump when the cache key or entry layout changes (v1/v2 keys were unsalted SHA-256)
MAX_FILE_BYTES = 50 * 1024 * 1024  # log and scan cache are rotated (one .1 file kept) above this size


def cache_filename(model_tag: str, threshold: float) -> str:
    """Cache file name: format, rule set, model identity and threshold, so a cache is never reused after any of them change."""
    rules = re.sub(r"[^A-Za-z0-9._-]", "_", str(getattr(detect, "RULES_VERSION", "0")))
    tag = re.sub(r"[^A-Za-z0-9]", "", model_tag) or "patterns"
    return f"scan-cache-{CACHE_FORMAT}-r{rules}-{tag}-t{threshold:g}.jsonl"


def open_private(path: str):
    """Open for appending, creating with mode 0600 and tightening an existing file that is more open."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        if os.fstat(fd).st_mode & 0o077:
            os.fchmod(fd, 0o600)
    except OSError:
        pass
    return os.fdopen(fd, "a", encoding="utf-8")


def rotate_if_big(path: str, max_bytes: int = MAX_FILE_BYTES) -> bool:
    try:
        if os.path.getsize(path) > max_bytes:
            os.replace(path, path + ".1")
            return True
    except OSError:
        pass
    return False


def append_line(path: str, line: str, max_bytes: int = MAX_FILE_BYTES):
    rotate_if_big(path, max_bytes)
    with open_private(path) as f:
        f.write(line)


@dataclass
class Finding:
    path: str          # JSON path of the string, e.g. messages[3].content[0].text
    start: int
    end: int
    cls: str
    score: float
    rules: list
    fp: str            # salted fingerprint (hex, 12 chars) -> allowlisting without storing the value

    key: str = ""      # the variable / field name in front of the value (never the value)
    shape: str = ""    # length, character classes and entropy of the value (never the value)
    ctx: str = ""      # --explain only: masked text before the value; never shown in block messages or the console
    in_key: bool = False  # True when the match came from a JSON object key name (cannot be redacted in place)

    def public(self):
        d = {"location": f"{self.path}@{self.start}", "class": self.cls, "score": round(self.score, 3),
             "rules": self.rules, "fp": self.fp}
        if self.key:
            d["key"] = self.key
        if self.shape:
            d["shape"] = self.shape
        if self.ctx:
            d["explain_left"] = self.ctx
        return d


B64_OPAQUE_RE = re.compile(r"[A-Za-z0-9+/_\-][A-Za-z0-9+/_\-\r\n]*={0,2}")
_ENC_SEG_RE = re.compile(r"[A-Za-z0-9+/_\-]+={0,2}")
_MIME_RE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,31}/[a-z0-9][a-z0-9.+-]{0,95}")
_MIME_PARAM_NAMES = frozenset({"codec", "codecs", "rate", "channels", "bitrate"})
_MIME_PARAM_RE = re.compile(r" *([A-Za-z]+)=(?:\"([A-Za-z0-9.,+-]{1,16})\"|([A-Za-z0-9.,+-]{1,16}))")
_AUDIO_FORMAT_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,15}")
_TEXT_LIKE_MIMES = frozenset({
    "application/json",
    "application/xml",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/yaml",
    "application/x-yaml",
    "application/toml",
    "application/x-sh",
    "application/x-shellscript",
    "application/sql",
    "application/x-www-form-urlencoded",
    "application/x-pem-file",
    "application/csv",
})
_ENCRYPTED_CONTENT_TYPES = frozenset({
    "reasoning",
    "compaction",
    "compaction_summary",
    "web_search_result",
    "advisor_redacted_result",
})
_GEMINI_PART_KEYS = frozenset({
    "text", "thought",
    "functionCall", "function_call",
    "functionResponse", "function_response",
    "inlineData", "inline_data",
    "fileData", "file_data",
    "executableCode", "executable_code",
    "codeExecutionResult", "code_execution_result",
})


def _looks_base64(v: str) -> bool:
    return bool(B64_OPAQUE_RE.fullmatch(v.rstrip("\r\n")))


def _looks_encrypted_blob(v: str) -> bool:
    """Base64/base64url alphabet with '.' as separator and '=' only as padding (never matches NAME=value)."""
    if not v or v[0] == "." or v[-1] == ".":
        return False
    parts = v.split(".")
    last = len(parts) - 1
    for i, p in enumerate(parts):
        if not p:
            if i == 0 or i == last:
                return False
            continue
        if not _ENC_SEG_RE.fullmatch(p):
            return False
        if "=" in p and i < last and (len(p) < 16 or len(p) % 4 != 0):
            return False
    return True


def _is_binary_mime(mime, prefixes: tuple[str, ...] | None = None) -> bool:
    """True for non-text MIME types; text/* and text-like application/XML/JSON types are always scanned."""
    if not isinstance(mime, str):
        return False
    m = mime.strip()
    parts = m.split(";")
    if len(parts) > 5:
        return False
    base = parts[0]
    if base != "audio/L16" and not _MIME_RE.fullmatch(base):
        return False
    for param in parts[1:]:
        pm = _MIME_PARAM_RE.fullmatch(param)
        if not pm or pm.group(1).lower() not in _MIME_PARAM_NAMES:
            return False
    bl = base.lower()
    if bl.startswith("text/") or bl in _TEXT_LIKE_MIMES or bl.endswith(("+json", "+xml")):
        return False
    if prefixes is not None and not bl.startswith(prefixes):
        return False
    return True


def _looks_binary_data_uri(v: str, prefixes: tuple[str, ...] | None = None) -> bool:
    if len(v) <= 200 or not v.startswith("data:"):
        return False
    sep = v.find(";base64,", 5, 260)
    if sep == -1:
        return False
    if not _is_binary_mime(v[5:sep], prefixes=prefixes):
        return False
    payload = v[sep + 8:]
    return len(payload) > 100 and _looks_base64(payload)


def _is_opaque_field(obj: dict, k: str, v, parent_key: str, path: str = "") -> bool:
    """True only for known opaque/binary/encrypted API fields (images, PDFs, audio, video, thinking/reasoning/tool blobs)."""
    if not isinstance(v, str) or len(v) <= 200:
        return False
    otype = obj.get("type")
    if k == "data":
        # Anthropic image/document base64 source: {"source": {"type": "base64", "media_type": ..., "data": "..."}}
        if parent_key == "source" and otype == "base64":
            return _is_binary_mime(obj.get("media_type")) and _looks_base64(v)
        # Gemini inlineData / inline_data: {"inlineData": {"mimeType": "image/png", "data": "..."}}
        if parent_key in ("inlineData", "inline_data"):
            mime = obj.get("mimeType") if "mimeType" in obj else obj.get("mime_type")
            return _is_binary_mime(mime) and _looks_base64(v)
        # MCP image / audio content block: {"type": "image"|"audio", "mimeType": "image/png"|"audio/wav", "data": "..."}
        if otype == "image":
            mime = obj.get("mimeType") if "mimeType" in obj else obj.get("mime_type")
            return _is_binary_mime(mime, prefixes=("image/",)) and _looks_base64(v)
        if otype == "audio":
            mime = obj.get("mimeType") if "mimeType" in obj else obj.get("mime_type")
            return _is_binary_mime(mime, prefixes=("audio/",)) and _looks_base64(v)
        # OpenAI / OpenRouter input_audio: {"input_audio": {"data": "...", "format": "wav"}}
        # or flat {"type": "input_audio", "data": "...", "format": "wav"}
        if parent_key == "input_audio" or otype == "input_audio":
            fmt = obj.get("format")
            if isinstance(fmt, str) and _AUDIO_FORMAT_RE.fullmatch(fmt):
                return _looks_base64(v)
        # OpenAI Chat Completions assistant audio echoed back
        if parent_key == "audio" and isinstance(obj.get("id"), str) and ("transcript" in obj or "expires_at" in obj):
            return _looks_base64(v)
        # Anthropic redacted_thinking / OpenRouter reasoning.encrypted
        if otype in ("redacted_thinking", "reasoning.encrypted"):
            return _looks_encrypted_blob(v)
        return False
    if k == "blob":
        # MCP BlobResourceContents: {"uri": "...", "mimeType": "image/png", "blob": "..."}
        if isinstance(obj.get("uri"), str):
            mime = obj.get("mimeType") if "mimeType" in obj else obj.get("mime_type")
            return _is_binary_mime(mime) and _looks_base64(v)
        return False
    if k == "signature":
        if otype == "thinking" or (isinstance(otype, str) and (otype == "reasoning" or otype.startswith("reasoning."))):
            return _looks_encrypted_blob(v)
        return False
    if k == "encrypted_content":
        if isinstance(otype, str) and (otype in _ENCRYPTED_CONTENT_TYPES or otype.startswith("reasoning.")):
            return _looks_encrypted_blob(v)
        return False
    if k == "encrypted_index":
        # Anthropic web search citation: {"type": "web_search_result_location", "encrypted_index": "..."}
        if otype == "web_search_result_location":
            return _looks_encrypted_blob(v)
        return False
    if k == "encrypted_stdout":
        # Anthropic encrypted code execution result: {"type": "encrypted_code_execution_result", "encrypted_stdout": "..."}
        if otype == "encrypted_code_execution_result":
            return _looks_encrypted_blob(v)
        return False
    if k in ("thoughtSignature", "thought_signature"):
        # Native Gemini Part
        if any(pk in obj for pk in _GEMINI_PART_KEYS):
            return _looks_encrypted_blob(v)
        # Gemini through OpenAI-compatible format: extra_content.google.thought_signature
        if parent_key == "google" and (path == "extra_content.google" or path.endswith(".extra_content.google")):
            return _looks_encrypted_blob(v)
        return False
    if k == "file_data":
        # OpenAI Chat Completions file.file_data and Responses API input_file.file_data (binary data URI only)
        if parent_key == "file" or otype == "input_file":
            return _looks_binary_data_uri(v)
        return False
    if k == "result":
        # OpenAI Responses API image_generation_call base64 image result
        if otype == "image_generation_call":
            return _looks_base64(v)
        return False
    if k == "url":
        if parent_key == "image_url":
            return _looks_binary_data_uri(v, prefixes=("image/",))
        if parent_key == "video_url":
            return _looks_binary_data_uri(v, prefixes=("video/",))
        return False
    if k == "image_url":
        if otype in ("input_image", "computer_screenshot"):
            return _looks_binary_data_uri(v, prefixes=("image/",))
        return False
    if k == "audio_url":
        if otype == "input_audio":
            return _looks_binary_data_uri(v, prefixes=("audio/",))
        return False
    if k == "video_url":
        if otype in ("input_video", "video_url"):
            return _looks_binary_data_uri(v, prefixes=("video/",))
        return False
    return False


def _iter_items(obj, path="", parent_key="", include_keys=False):
    """Yield (path, string, is_key, raw_key_path) for string values (and optionally JSON object keys)."""
    if isinstance(obj, str):
        yield path, obj, False, ""
    elif isinstance(obj, dict):
        for k, v in obj.items():
            child = f"{path}.{k}" if path else k
            if include_keys and isinstance(k, str):
                kpath = f"{path}.<key>" if path else "<key>"
                yield kpath, k, True, child
            if _is_opaque_field(obj, k, v, parent_key, path):
                continue
            yield from _iter_items(v, child, k, include_keys=include_keys)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _iter_items(v, f"{path}[{i}]", "", include_keys=include_keys)


def iter_strings(obj, path=""):
    """Yield (path, string) for every non-opaque string value in the JSON body."""
    for p, s, _, _ in _iter_items(obj, path=path, include_keys=False):
        yield p, s


def _is_skipped_path(p: str) -> bool:
    """Skip only top-level tool definitions (`tools`), `model`, and `metadata.user_id`."""
    return p in ("model", "metadata.user_id", "tools") or p.startswith(("tools[", "tools."))


def _iter_segments(body):
    for p, s, is_key, raw_prefix in _iter_items(body, include_keys=True):
        if len(s) < 8 or _is_skipped_path(p):
            continue
        yield p, s, is_key, raw_prefix


def segments(body: dict):
    for p, s, _, _ in _iter_segments(body):
        yield p, s


class Scanner:
    def __init__(self, scorer=None, threshold=0.5, salt: bytes | None = None, cache_size=50000, allow_fps=(),
                 cache_path: str | None = None, prefilter=None, max_file_bytes: int = MAX_FILE_BYTES):
        self.scorer = scorer
        self.prefilter = prefilter
        self.explain = False
        self.stats = {"candidates": 0, "prefiltered": 0, "model_calls": 0}
        self.threshold = threshold
        self.salt = salt or os.urandom(16)
        self.cache: OrderedDict[str, list] = OrderedDict()
        self.wcache: OrderedDict[bytes, float] = OrderedDict()  # window hash -> score (no text kept)
        self.cache_size = cache_size
        self.allow = set(allow_fps)
        # persistent cache: segment hash -> hits (offsets, class, score, salted fingerprint); never text or values
        self.cache_path = cache_path
        self.max_file_bytes = max_file_bytes
        self._cache_bytes = 0
        if cache_path:
            for p in (cache_path + ".1", cache_path):
                if not os.path.exists(p):
                    continue
                with open(p, encoding="utf-8") as f:
                    for line in f:
                        try:
                            d = json.loads(line)
                            self.cache[d["h"]] = [tuple(x) for x in d["hits"]]
                        except (ValueError, KeyError, TypeError):
                            continue
            while len(self.cache) > cache_size:
                self.cache.popitem(last=False)
            rotate_if_big(cache_path, max_file_bytes)
            self._cache_f = open_private(cache_path)
            self._cache_bytes = os.path.getsize(cache_path)
        else:
            self._cache_f = None

    def fingerprint(self, value: str) -> str:
        return hmac.new(self.salt, value.encode(), hashlib.sha256).hexdigest()[:12]

    def seg_key(self, s: str) -> str:
        """Cache key of a text segment: HMAC-SHA256 under the per-install salt (an unsalted hash of a short secret
        could be confirmed or brute-forced by anyone who reads the cache file)."""
        return hmac.new(self.salt, s.encode(), hashlib.sha256).hexdigest()

    def _scan_text(self, text: str):
        cands = detect.extract(text)
        if not cands:
            return []
        if self.scorer is not None and self.scorer.ok:
            wins = [detect.window(text, c) for c in cands]
            keys = [hmac.digest(self.salt, w.encode(), "sha256")[:16] for w in wins]
            todo = [i for i, k in enumerate(keys) if k not in self.wcache]
            self.stats["candidates"] += len(cands)
            if todo and self.prefilter is not None and self.prefilter.ok:
                keep = []
                for i in todo:
                    c = cands[i]
                    if c.strength < 3 and c.cls not in ("password_value", "password_prose") and self.prefilter.skip(wins[i]):
                        self.wcache[keys[i]] = 0.0
                        self.stats["prefiltered"] += 1
                    else:
                        keep.append(i)
                todo = keep
            self.stats["model_calls"] += len(todo)
            if todo:
                for i, p in zip(todo, self.scorer.score([wins[i] for i in todo])):
                    self.wcache[keys[i]] = p
                while len(self.wcache) > 4 * self.cache_size:
                    self.wcache.popitem(last=False)
            probs = [self.wcache[k] for k in keys]
        else:
            probs = [1.0 if c.rule_secret else 0.0 for c in cands]
        out = []
        for c, p in zip(cands, probs):
            if KNOWN_FORMAT_FLOOR and c.exact_format:
                p = max(p, KNOWN_FORMAT_FLOOR)
            if p >= self.threshold:
                v = text[c.start:c.end]
                km = KEY_RE.search(text[max(0, c.start - 48):c.start])
                meta = (km.group(1)[-40:] if km else "",
                        f"len{len(v)} cc{detect.char_classes(v)} H{detect.shannon(v):.1f}")
                if self.explain:
                    # debug only: the 40 chars before the value, with every candidate span in them masked
                    a0 = max(0, c.start - 40)
                    left = list(text[a0:c.start])
                    for o in cands:
                        for j in range(max(o.start, a0), min(o.end, c.start)):
                            left[j - a0] = "•"
                    meta = meta + ("".join(left),)  # in-memory only: put() does not persist entries while explaining
                out.append((c.start, c.end, c.cls, p, sorted(c.rules), self.fingerprint(v), meta))
        return out

    def put(self, key, hits):
        self.cache[key] = hits
        if self._cache_f and not self.explain:
            line = json.dumps({"h": key, "hits": hits}) + "\n"
            self._cache_f.write(line)
            self._cache_f.flush()
            self._cache_bytes += len(line)
            if self._cache_bytes > self.max_file_bytes:
                self._cache_f.close()
                rotate_if_big(self.cache_path, 0)
                self._cache_f = open_private(self.cache_path)
                self._cache_bytes = 0
        if len(self.cache) > self.cache_size:
            self.cache.popitem(last=False)

    def history_paths(self, body: dict, tail: int):
        """Message paths older than the last `tail` messages: eligible for deferral only when cold_chars > 0."""
        out = set()
        if not isinstance(body, dict):
            return out
        tail = max(0, tail)
        for k in ("messages", "input", "contents"):
            v = body.get(k)
            if isinstance(v, list) and len(v) > tail:
                out |= {f"{k}[{i}]" for i in range(len(v) - tail)}
        return out

    def scan(self, body: dict, cold_chars: int = 0, tail: int = 4):
        """cold_chars > 0: opt-in deferral when unseen text exceeds the limit; only the system prompt and the last
        `tail` messages are scanned synchronously, while older items are returned in stats["deferred"] for a
        background scan. Default is 0 (scan all scannable unseen text synchronously before forwarding)."""
        t = time.perf_counter()
        findings, n_seg, n_new, chars_new = [], 0, 0, 0
        deferred = []
        hist = set()
        masked_prefixes: list[tuple[str, str]] = []
        segs = [(p, s, is_key, raw_prefix, self.seg_key(s)) for p, s, is_key, raw_prefix in _iter_segments(body)]
        if cold_chars > 0:
            unseen = sum(len(s) for _, s, _, _, k in segs if k not in self.cache)
            if unseen > cold_chars:
                hist = self.history_paths(body, tail)
        for path, s, is_key, raw_prefix, key in segs:
            n_seg += 1
            hits = self.cache.get(key)
            if hits is None and hist and path.split(".")[0] in hist:
                deferred.append((path, s))
                continue
            if hits is None:
                n_new += 1
                chars_new += len(s)
                hits = self._scan_text(s)
                self.put(key, hits)
            else:
                self.cache.move_to_end(key)
            kept = []
            for (a, b, cls, p, rules, fp, meta) in hits:
                rules, meta = list(rules), tuple(meta)
                if fp in self.allow:
                    continue
                kept.append((a, b, cls, p, rules, fp, meta))
            out_path = path
            if masked_prefixes:
                for raw_p, mask_p in reversed(masked_prefixes):
                    if out_path == raw_p:
                        out_path = mask_p
                        break
                    if out_path.startswith(raw_p + ".") or out_path.startswith(raw_p + "["):
                        out_path = mask_p + out_path[len(raw_p):]
                        break
            if is_key and kept and raw_prefix:
                masked_prefixes.append((raw_prefix, out_path))
            for (a, b, cls, p, rules, fp, meta) in kept:
                f = Finding(out_path, a, b, cls, p, rules, fp, meta[0], meta[1], in_key=is_key)
                if len(meta) > 2:
                    f.ctx = meta[2]
                findings.append(f)
        stats = {"segments": n_seg, "new_segments": n_new, "new_chars": chars_new,
                 "scan_ms": round(1000 * (time.perf_counter() - t), 2)}
        if deferred:
            stats["deferred"] = deferred
        return findings, stats


def redact(body: dict, findings: list[Finding]):
    """Replace each finding in place with a stable marker. Deterministic, so the prompt-cache prefix stays stable."""
    by_path: dict[str, list[Finding]] = {}
    for f in findings:
        by_path.setdefault(f.path, []).append(f)

    def walk(obj, path=""):
        if isinstance(obj, str):
            fs = by_path.get(path)
            if not fs:
                return obj
            s = obj
            for f in sorted(fs, key=lambda f: -f.start):
                s = s[:f.start] + f"[REDACTED:{f.cls}:{f.fp[:6]}]" + s[f.end:]
            return s
        if isinstance(obj, dict):
            return {k: walk(v, f"{path}.{k}" if path else k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(obj)]
        return obj

    return walk(body)
