"""Regression tests for independent review findings F1–F4 and RULES_VERSION cache invalidation.

All credentials are synthetic fake values generated at runtime; all requests target the local in-process mock server.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import time

import pytest

import fakekeys
from harness import Harness, conf_text
from llm_secret_guard import cli, detect, proxy, scan


def run(coro):
    return asyncio.run(coro)


def _pad(tag: str, n: int = 350) -> str:
    """Clean, low-entropy filler text (>200 chars) with no secret candidates."""
    line = f"status line for {tag}: check completed without warnings.\n"
    return (line * ((n // len(line)) + 2))[:n]


def _sha256_lines(n: int) -> str:
    """Generate `n` distinct 64-char hex lines (each becomes one candidate in detect.extract)."""
    return "".join(f"{hashlib.sha256(str(i).encode()).hexdigest()}  file{i}.txt\n" for i in range(n))


def _fake_b64(nbytes: int = 1500) -> str:
    """Deterministic high-entropy base64 blob (>2000 chars) resembling an image/PDF/encrypted blob."""
    raw = b"".join(hashlib.sha256(f"blob-{i}".encode()).digest() for i in range((nbytes // 32) + 1))[:nbytes]
    return base64.b64encode(raw).decode("ascii")


def _read_cache_entries(conf_dir) -> list[dict]:
    entries = []
    for name in sorted(os.listdir(conf_dir)):
        if name.startswith("scan-cache-"):
            with open(os.path.join(conf_dir, name), encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        entries.append(json.loads(line))
    return entries


# ---------------------------------------------------------------------------
# F1: > 5,000 candidates in one string must fail closed (never drop / cache)
# ---------------------------------------------------------------------------

def test_f1_extract_raises_above_cap():
    key = fakekeys.github_token()
    text = _sha256_lines(5005) + f"GITHUB_TOKEN={key}\n"
    with pytest.raises(detect.TooManyCandidatesError):
        detect.extract(text)


@pytest.mark.parametrize("mode", ["block", "redact", "ask"])
def test_f1_over_5000_candidates_refused_502_and_not_cached(conf, mode):
    key = fakekeys.github_token()
    text = _sha256_lines(5005) + f"GITHUB_TOKEN={key}\n"
    body = {"model": "x", "messages": [{"role": "user", "content": text}]}

    async def go():
        async with Harness(mode, "--ask-timeout", "0.3") as h:
            r = await h.post(body)
            assert r.status == 502, f"{mode}: expected 502, got {r.status} {r.text}"
            assert proxy.MSG_SCANNER_ERROR in r.text
            assert key not in r.text
            assert h.received == []
            errs = [d for d in h.log_lines() if d.get("msg") == "scanner error"]
            assert errs and errs[0]["error"] == "TooManyCandidatesError"
            assert key not in conf_text(conf)
            # Incomplete scan must never be cached as "no findings"
            seg_key = h.guard.scanner.seg_key(text)
            assert seg_key not in h.guard.scanner.cache
            assert not any(e.get("h") == seg_key for e in _read_cache_entries(conf))
            # A resend must still be refused (not served from cache)
            r2 = await h.post(body)
            assert r2.status == 502
            assert h.received == []
    run(go())


def test_f1_over_5000_candidates_observe_forwards_logs_error_and_does_not_cache(conf):
    key = fakekeys.github_token()
    text = _sha256_lines(5005) + f"GITHUB_TOKEN={key}\n"
    raw = json.dumps({"model": "x", "messages": [{"role": "user", "content": text}]}).encode()

    async def go():
        async with Harness("observe") as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200
            assert h.received == [raw]
            errs = await h.wait_log(lambda d: d.get("msg") == "observe scan error")
            assert errs[0]["error"] == "TooManyCandidatesError"
            assert key not in conf_text(conf)
            seg_key = h.guard.scanner.seg_key(text)
            assert seg_key not in h.guard.scanner.cache
            assert not any(e.get("h") == seg_key for e in _read_cache_entries(conf))
    run(go())


def test_f1_cli_scan_exits_nonzero_on_too_many_candidates(conf, tmp_path, monkeypatch, capsys):
    key = fakekeys.github_token()
    p = tmp_path / "huge.txt"
    p.write_text(_sha256_lines(5005) + f"GITHUB_TOKEN={key}\n", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["llm-secret-guard", "scan", str(p)])
    with pytest.raises(SystemExit) as e:
        cli.main()
    assert e.value.code == 2
    out = capsys.readouterr()
    assert "scanner error" in out.err
    assert key not in out.err and key not in out.out


@pytest.mark.parametrize("mode", ["block", "redact", "ask"])
def test_f1_stub_scorer_over_5000_does_not_leak_or_cache_clean(conf, mode):
    """With a scorer that marks hashes benign (like the real model), >5,000 candidates previously returned 200,
    leaked the secret after candidate 5,000, and persisted an empty 'hits: []' cache entry."""
    class StubScorer:
        ok = True
        def score(self, windows):
            return [0.99 if "ghp_" in w.split("[[ ")[1].split(" ]]")[0] else 0.01 for w in windows]

    key = fakekeys.github_token()
    text = _sha256_lines(5005) + f"GITHUB_TOKEN={key}\n"
    body = {"model": "x", "messages": [{"role": "user", "content": text}]}

    async def go():
        async with Harness(mode, "--ask-timeout", "0.3") as h:
            h.guard.scanner.scorer = StubScorer()
            r = await h.post(body)
            assert r.status == 502
            assert h.received == []
            seg_key = h.guard.scanner.seg_key(text)
            assert seg_key not in h.guard.scanner.cache
            assert not any(e.get("h") == seg_key for e in _read_cache_entries(conf))
    run(go())


# ---------------------------------------------------------------------------
# Cache invalidation: RULES_VERSION bump ignores old v0.3.1 (2026-12-05.2) cache
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["block", "redact", "ask", "observe"])
def test_rules_version_ignores_old_cache_file(conf, mode):
    assert detect.RULES_VERSION != "2026-12-05.2"
    os.makedirs(conf, mode=0o700, exist_ok=True)
    salt = b"\x11" * 16
    with open(conf / "salt", "wb") as f:
        f.write(salt)
    key = fakekeys.aws_key()
    body = fakekeys.tool_result_body(key)
    seg = body["messages"][2]["content"][0]["content"]
    seg_h = hmac.new(salt, seg.encode(), hashlib.sha256).hexdigest()
    # Poison a cache file written under the previous RULES_VERSION ("2026-12-05.2")
    old_cache = conf / "scan-cache-v3-r2026-12-05.2-patterns-t0.5.jsonl"
    old_cache.write_text(json.dumps({"h": seg_h, "hits": []}) + "\n", encoding="utf-8")

    async def go():
        async with Harness(mode, "--ask-timeout", "0.3") as h:
            assert os.path.basename(h.guard.scanner.cache_path) != old_cache.name
            r = await h.post(body)
            if mode in ("block", "ask"):
                assert r.status == 400
                assert h.received == []
            elif mode == "redact":
                assert r.status == 200
                assert key not in h.received[0].decode()
                assert "[REDACTED:aws_access_key_id:" in h.received[0].decode()
            else:
                assert r.status == 200
                lines = await h.wait_log(lambda d: d.get("action") == "observed")
                assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert key not in conf_text(conf)
    run(go())


# ---------------------------------------------------------------------------
# F2: readable text in data / signature / encrypted_content must be scanned
# ---------------------------------------------------------------------------

def _f2_anthropic_text_doc(k: str):
    return {"model": "claude-sonnet", "messages": [{"role": "user", "content": [
        {"type": "document", "source": {"type": "text", "media_type": "text/plain",
                                        "data": _pad("anth_doc") + f"AWS_ACCESS_KEY_ID={k}\n"}}
    ]}]}


def _f2_gemini_function_response_data(k: str):
    return {"contents": [{"role": "user", "parts": [
        {"functionResponse": {"name": "read_file", "response": {"data": _pad("gem_resp") + f"AWS_ACCESS_KEY_ID={k}\n"}}}
    ]}]}


def _f2_tool_input_data(k: str):
    return {"model": "x", "messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "t1", "name": "write_file", "input": {"data": _pad("tool_data") + f"AWS_ACCESS_KEY_ID={k}\n"}}
    ]}]}


def _f2_tool_input_signature(k: str):
    return {"model": "x", "messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "t1", "name": "verify", "input": {"signature": _pad("tool_sig") + f"AWS_ACCESS_KEY_ID={k}\n"}}
    ]}]}


def _f2_tool_input_encrypted_content(k: str):
    return {"model": "x", "messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "t1", "name": "save",
         "input": {"encrypted_content": _pad("tool_enc") + f"AWS_ACCESS_KEY_ID={k}\n"}}
    ]}]}


F2_CASES = [
    ("anthropic_text_doc", _f2_anthropic_text_doc),
    ("gemini_func_resp_data", _f2_gemini_function_response_data),
    ("tool_input_data", _f2_tool_input_data),
    ("tool_input_signature", _f2_tool_input_signature),
    ("tool_input_encrypted_content", _f2_tool_input_encrypted_content),
]


@pytest.mark.parametrize("name,builder", F2_CASES, ids=[x[0] for x in F2_CASES])
def test_f2_readable_text_fields_caught_in_all_modes(conf, name, builder):
    async def go():
        # block
        key = fakekeys.aws_key()
        async with Harness("block") as h:
            r = await h.post(builder(key))
            assert r.status == 400, f"{name} block: {r.status}"
            assert h.received == []
            assert key not in r.text and key not in conf_text(conf)
        # redact
        key = fakekeys.aws_key()
        async with Harness("redact") as h:
            r = await h.post(builder(key))
            assert r.status == 200, f"{name} redact: {r.status}"
            sent = h.received[0].decode()
            assert "[REDACTED:aws_access_key_id:" in sent and key not in sent
            assert key not in conf_text(conf)
        # ask (timeout -> block)
        key = fakekeys.aws_key()
        async with Harness("ask", "--ask-timeout", "0.3") as h:
            r = await h.post(builder(key))
            assert r.status == 400, f"{name} ask: {r.status}"
            assert h.received == []
            assert key not in conf_text(conf)
        # observe
        key = fakekeys.aws_key()
        raw = json.dumps(builder(key)).encode()
        async with Harness("observe") as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200 and h.received == [raw]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert key not in conf_text(conf)
    run(go())


# ---------------------------------------------------------------------------
# F3: input_schema inside messages/input/contents must be scanned
# ---------------------------------------------------------------------------

F3_CASES = [
    ("anthropic_msg_input_schema", lambda k: {
        "model": "x", "messages": [{"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "w", "input": {"input_schema": {"x": f"AWS_ACCESS_KEY_ID={k}\n"}}}
        ]}]
    }),
    ("responses_input_schema", lambda k: {
        "model": "x", "input": [
            {"type": "function_call_output", "call_id": "c1", "output": {"input_schema": {"x": f"AWS_ACCESS_KEY_ID={k}\n"}}}
        ]
    }),
    ("gemini_contents_input_schema", lambda k: {
        "contents": [{"role": "user", "parts": [
            {"functionResponse": {"name": "r", "response": {"input_schema": {"x": f"AWS_ACCESS_KEY_ID={k}\n"}}}}
        ]}]
    }),
]


@pytest.mark.parametrize("name,builder", F3_CASES, ids=[x[0] for x in F3_CASES])
def test_f3_input_schema_in_messages_caught_in_all_modes(conf, name, builder):
    async def go():
        key = fakekeys.aws_key()
        async with Harness("block") as h:
            assert (await h.post(builder(key))).status == 400 and h.received == []
        key = fakekeys.aws_key()
        async with Harness("redact") as h:
            r = await h.post(builder(key))
            assert r.status == 200 and "[REDACTED:aws_access_key_id:" in h.received[0].decode() and key not in h.received[0].decode()
        key = fakekeys.aws_key()
        async with Harness("ask", "--ask-timeout", "0.3") as h:
            assert (await h.post(builder(key))).status == 400 and h.received == []
        key = fakekeys.aws_key()
        raw = json.dumps(builder(key)).encode()
        async with Harness("observe") as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200 and h.received == [raw]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert key not in conf_text(conf)
    run(go())


# ---------------------------------------------------------------------------
# F4a: JSON object key names scanned; refused across block/redact/ask
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("key_fmt", ["assign", "bare"])
def test_f4a_secret_in_json_key_name_caught_in_all_modes(conf, key_fmt):
    def make_body(k: str):
        kname = f"AWS_ACCESS_KEY_ID={k}" if key_fmt == "assign" else k
        return {"model": "x", "messages": [{"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "w", "input": {kname: "x"}}
        ]}]}

    async def go():
        # block -> 400
        key = fakekeys.aws_key()
        async with Harness("block") as h:
            r = await h.post(make_body(key))
            assert r.status == 400 and h.received == []
            assert key not in r.text and key not in conf_text(conf)
            assert "<key>" in r.text
        # redact -> 400 (cannot rewrite JSON object keys safely)
        key = fakekeys.aws_key()
        async with Harness("redact") as h:
            r = await h.post(make_body(key))
            assert r.status == 400 and h.received == []
            assert key not in r.text and key not in conf_text(conf)
        # ask -> 400 on timeout, 200 after approval
        key = fakekeys.aws_key()
        async with Harness("ask", "--ask-timeout", "0.3") as h:
            r = await h.post(make_body(key))
            assert r.status == 400 and h.received == []
            assert key not in conf_text(conf)
        key = fakekeys.aws_key()
        async with Harness("ask", "--ask-timeout", "20") as h:
            task = asyncio.create_task(h.post(make_body(key)))
            pid = None
            for _ in range(100):
                pending = (await h.request("GET", "/_guard/")).json()["pending"]
                if pending:
                    pid = pending[0]["id"]
                    break
                await asyncio.sleep(0.05)
            assert pid and h.received == []
            assert (await h.request("POST", f"/_guard/approve/{pid}", headers={"X-Guard-Token": h.guard.token})).status == 200
            assert (await asyncio.wait_for(task, 10)).status == 200 and len(h.received) == 1
        # observe -> 200 forwarded + finding logged without key value
        key = fakekeys.aws_key()
        raw = json.dumps(make_body(key)).encode()
        async with Harness("observe") as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200 and h.received == [raw]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert "<key>" in lines[0]["findings"][0]["location"]
            assert key not in conf_text(conf)
    run(go())


def test_f4a_secret_key_never_leaks_into_child_value_finding_path(conf):
    k1, k2 = fakekeys.aws_key(), fakekeys.github_token()
    body = {"model": "x", "messages": [{"role": "user", "content": {k1: {k2: f"AWS_ACCESS_KEY_ID={fakekeys.aws_key()}"}}}]}

    async def go():
        async with Harness("block") as h:
            r = await h.post(body)
            assert r.status == 400 and h.received == []
            assert k1 not in r.text and k2 not in r.text
            assert k1 not in conf_text(conf) and k2 not in conf_text(conf)
    run(go())


# ---------------------------------------------------------------------------
# F4b: duplicate JSON keys rejected
# ---------------------------------------------------------------------------

def _dup_top_level(k: str) -> bytes:
    return (b'{"messages":[{"role":"user","content":"AWS_ACCESS_KEY_ID=' + k.encode() +
            b'"}],"messages":[{"role":"user","content":"hello there"}]}')


def _dup_nested(k: str) -> bytes:
    return (b'{"model":"x","messages":[{"role":"user","content":"AWS_ACCESS_KEY_ID=' + k.encode() +
            b'","content":"hello there"}]}')


@pytest.mark.parametrize("name,builder", [("top_level", _dup_top_level), ("nested", _dup_nested)])
def test_f4b_duplicate_json_keys_refused_in_all_modes(conf, name, builder):
    async def go():
        for mode in ("block", "redact", "ask"):
            raw = builder(fakekeys.aws_key())
            async with Harness(mode, "--ask-timeout", "0.3") as h:
                r = await h.post(data=raw, headers={"Content-Type": "application/json"})
                assert r.status == 400, f"{name}/{mode}: {r.status}"
                assert proxy.MSG_UNSCANNABLE in r.text
                assert h.received == []
                warns = [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
                assert warns and warns[-1]["reason"] == "duplicate JSON object key"
        raw = builder(fakekeys.aws_key())
        async with Harness("observe") as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200 and h.received == [raw]
            warns = [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
            assert warns and warns[-1]["reason"] == "duplicate JSON object key" and warns[-1]["action"] == "forwarded-unscanned"
    run(go())


# ---------------------------------------------------------------------------
# F4c: non-empty unscannable body refused on ANY HTTP method
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("method", ["GET", "DELETE", "HEAD", "OPTIONS"])
def test_f4c_non_empty_unscannable_body_refused_regardless_of_method(conf, method):
    async def go():
        for mode in ("block", "redact", "ask"):
            raw = f"AWS_ACCESS_KEY_ID={fakekeys.aws_key()}".encode()
            async with Harness(mode, "--ask-timeout", "0.3") as h:
                r = await h.request(method, "/u/mock/v1/files/x", data=raw, headers={"Content-Type": "text/plain"})
                assert r.status == 400, f"{method}/{mode}: expected 400, got {r.status}"
                assert h.received == []
                warns = [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
                assert warns and warns[-1]["action"] == "refused"
        raw = f"AWS_ACCESS_KEY_ID={fakekeys.aws_key()}".encode()
        async with Harness("observe") as h:
            r = await h.request(method, "/u/mock/v1/files/x", data=raw, headers={"Content-Type": "text/plain"})
            assert r.status == 200 and h.received == [raw]
            warns = [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
            assert warns and warns[-1]["action"] == "forwarded-unscanned"
    run(go())


# ---------------------------------------------------------------------------
# Non-regression: real opaque shapes, top-level tools, empty GET/DELETE, exact cap
# ---------------------------------------------------------------------------

def test_nonreg_known_opaque_shapes_pass_fast_and_clean(conf):
    blob = _fake_b64(4000)  # >5,300 chars of high-entropy base64
    jwe_blob = _fake_b64(400) + "." + _fake_b64(400) + "." + _fake_b64(200)
    payloads = [
        # Anthropic base64 PNG image
        {"model": "claude-sonnet", "messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": blob}},
            {"type": "text", "text": "What is in this screenshot?"},
        ]}]},
        # Anthropic base64 PDF document
        {"model": "claude-sonnet", "messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": blob}},
        ]}]},
        # Anthropic thinking signature + redacted_thinking
        {"model": "claude-sonnet", "messages": [{"role": "assistant", "content": [
            {"type": "thinking", "thinking": "Let me inspect the function carefully.", "signature": blob},
            {"type": "redacted_thinking", "data": blob},
            {"type": "text", "text": "Here is the refactored code."},
        ]}]},
        # Gemini inlineData + inline_data + thoughtSignature
        {"contents": [{"role": "user", "parts": [
            {"inlineData": {"mimeType": "image/png", "data": blob}},
            {"inline_data": {"mime_type": "application/pdf", "data": blob}},
            {"text": "Describe the diagram.", "thought": True, "thoughtSignature": blob},
        ]}]},
        # OpenAI Responses reasoning encrypted_content + input_image data URI
        {"model": "gpt-5", "input": [
            {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "Checked tests."}],
             "encrypted_content": jwe_blob},
            {"type": "message", "role": "user", "content": [
                {"type": "input_image", "image_url": f"data:image/png;base64,{blob}"},
                {"type": "input_text", "text": "Check this screenshot."},
            ]},
        ]},
        # OpenAI Chat Completions image_url data URI + input_audio
        {"model": "gpt-5", "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{blob}"}},
            {"type": "input_audio", "input_audio": {"data": blob, "format": "wav"}},
        ]}]},
        # OpenRouter reasoning_details
        {"model": "x", "messages": [{"role": "assistant", "content": "Done.", "reasoning_details": [
            {"type": "reasoning.encrypted", "data": jwe_blob},
            {"type": "reasoning.text", "text": "Verified output.", "signature": blob},
        ]}]},
    ]

    async def go():
        async with Harness("block") as h:
            t0 = time.perf_counter()
            for i, p in enumerate(payloads):
                r = await h.post(p)
                assert r.status == 200, f"payload {i} falsely blocked: {r.text}"
            assert len(h.received) == len(payloads)
            assert (time.perf_counter() - t0) < 5.0
    run(go())


def test_nonreg_thinking_and_reasoning_plaintext_still_scanned(conf):
    blob = _fake_b64(400)
    k1, k2 = fakekeys.aws_key(), fakekeys.aws_key()
    p_think = {"model": "claude-sonnet", "messages": [{"role": "assistant", "content": [
        {"type": "thinking", "thinking": f"Found AWS_ACCESS_KEY_ID={k1} in env.", "signature": blob},
    ]}]}
    p_reason = {"model": "gpt-5", "input": [
        {"type": "reasoning", "summary": [{"type": "summary_text", "text": f"AWS_ACCESS_KEY_ID={k2}"}],
         "encrypted_content": blob},
    ]}

    async def go():
        async with Harness("block") as h:
            assert (await h.post(p_think)).status == 400
            assert (await h.post(p_reason)).status == 400
            assert h.received == []
    run(go())


def test_nonreg_top_level_tools_input_schema_still_skipped(conf):
    body = {
        "model": "claude-sonnet",
        "tools": [{"name": "read", "description": "Read a file",
                   "input_schema": {"type": "object", "properties": {
                       "token": {"type": "string", "description": f"Example AWS_ACCESS_KEY_ID={fakekeys.aws_key()}"}
                   }}}],
        "messages": [{"role": "user", "content": "Please refactor utils.py cleanly."}],
    }

    async def go():
        async with Harness("block") as h:
            assert (await h.post(body)).status == 200 and len(h.received) == 1
    run(go())


@pytest.mark.parametrize("method", ["GET", "DELETE", "HEAD", "OPTIONS"])
def test_nonreg_empty_body_requests_still_pass(conf, method):
    async def go():
        async with Harness("block") as h:
            r = await h.request(method, "/u/mock/v1/models")
            assert r.status == 200
            assert not [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
    run(go())


def test_nonreg_f1_boundary_5000_candidates_allowed():
    text = _sha256_lines(5000)
    cands = detect.extract(text)
    assert len(cands) == 5000


@pytest.mark.skipif(not os.environ.get("LLM_GUARD_TEST_MODEL"), reason="set LLM_GUARD_TEST_MODEL to a model directory")
def test_review_fixes_end_to_end_with_real_model(conf):
    model = os.environ["LLM_GUARD_TEST_MODEL"]
    blob = _fake_b64(4000)

    async def go():
        async with Harness("block", "--model", model) as h:
            assert h.guard.model_ok
            # Clean opaque image + reasoning pass
            assert (await h.post({
                "model": "claude-sonnet",
                "messages": [
                    {"role": "assistant", "content": [{"type": "thinking", "thinking": "Checking image.", "signature": blob}]},
                    {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": blob}}]},
                ],
            })).status == 200
            assert len(h.received) == 1

            # F1: > 5000 candidates -> 502
            r_f1 = await h.post({"model": "x", "messages": [{"role": "user", "content": _sha256_lines(5005) + f"GITHUB_TOKEN={fakekeys.github_token()}\n"}]})
            assert r_f1.status == 502

            # F2: Anthropic text doc, Gemini functionResponse.response.data, tool input.data -> 400
            for _, b in F2_CASES:
                assert (await h.post(b(fakekeys.aws_key()))).status == 400

            # F3: input_schema inside messages -> 400
            for _, b in F3_CASES:
                assert (await h.post(b(fakekeys.aws_key()))).status == 400

            # F4a: JSON key name -> 400
            for kname in (f"AWS_ACCESS_KEY_ID={fakekeys.aws_key()}", f"GITHUB_TOKEN={fakekeys.github_token()}"):
                assert (await h.post({"model": "x", "messages": [{"role": "assistant", "content": [
                    {"type": "tool_use", "id": "t1", "name": "w", "input": {kname: "x"}}
                ]}]})).status == 400

            # F4b: duplicate JSON keys -> 400
            assert (await h.post(data=_dup_top_level(fakekeys.aws_key()), headers={"Content-Type": "application/json"})).status == 400

            # F4c: GET & DELETE non-JSON body -> 400
            assert (await h.request("GET", "/u/mock/v1/files/x", data=f"AWS_ACCESS_KEY_ID={fakekeys.aws_key()}".encode())).status == 400
            assert (await h.request("DELETE", "/u/mock/v1/files/x", data=f"AWS_ACCESS_KEY_ID={fakekeys.aws_key()}".encode())).status == 400

            # Only the initial clean request was ever forwarded
            assert len(h.received) == 1

        # Redact mode with real model: F4a JSON key name must still be refused (400), F2/F3 redacted (200)
        async with Harness("redact", "--model", model) as h:
            k = fakekeys.aws_key()
            r_key = await h.post({"model": "x", "messages": [{"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "w", "input": {f"AWS_ACCESS_KEY_ID={k}": "x"}}
            ]}]})
            assert r_key.status == 400 and h.received == []
            k2 = fakekeys.aws_key()
            r_f2 = await h.post(_f2_anthropic_text_doc(k2))
            assert r_f2.status == 200 and len(h.received) == 1
            assert "[REDACTED:" in h.received[0].decode() and k2 not in h.received[0].decode()
    run(go())
