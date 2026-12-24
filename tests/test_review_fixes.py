"""Regression tests for independent review findings F1–F4 and RULES_VERSION cache invalidation.

All credentials are synthetic fake values generated at runtime; all requests target the local in-process mock server.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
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
    return line * ((n // len(line)) + 1)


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


# ---------------------------------------------------------------------------
# Round 2: extended opaque API shapes + strict base64/encrypted alphabet checks
# ---------------------------------------------------------------------------

def _rand_blobs(seed: int = 42, sizes=(400, 3000)):
    rnd = random.Random(seed)
    out = []
    for n in sizes:
        for i in range(4):
            raw = rnd.randbytes(n)
            b = (base64.urlsafe_b64encode if i % 2 else base64.b64encode)(raw).decode("ascii")
            out.append(("gAAAAAB" if i % 2 else "") + b)
    return out


ROUND2_OPAQUE_SHAPES = [
    ("responses_compaction", lambda v: {
        "input": [{"type": "compaction", "id": "cmp_1", "encrypted_content": v}],
    }),
    ("compaction_summary", lambda v: {
        "input": [{"type": "compaction_summary", "encrypted_content": v}],
    }),
    ("anthropic_web_search", lambda v: {
        "messages": [{"role": "assistant", "content": [
            {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [
                {"type": "web_search_result", "title": "Docs", "url": "https://example.com", "encrypted_content": v},
            ]},
        ]}],
    }),
    ("anthropic_web_search_index", lambda v: {
        "messages": [{"role": "assistant", "content": [
            {"type": "text", "text": "See the docs.", "citations": [
                {"type": "web_search_result_location", "url": "https://example.com", "title": "Docs",
                 "encrypted_index": v, "cited_text": "Documentation excerpt."},
            ]},
        ]}],
    }),
    ("anthropic_encrypted_code_exec", lambda v: {
        "messages": [{"role": "assistant", "content": [
            {"type": "encrypted_code_execution_result", "encrypted_stdout": v, "return_code": 0, "stderr": ""},
        ]}],
    }),
    ("anthropic_advisor_redacted", lambda v: {
        "messages": [{"role": "assistant", "content": [
            {"type": "advisor_tool_result", "tool_use_id": "srvtoolu_2",
             "content": {"type": "advisor_redacted_result", "encrypted_content": v}},
        ]}],
    }),
    ("mcp_image", lambda v: {
        "messages": [{"role": "tool", "content": [{"type": "image", "mimeType": "image/png", "data": v}]}],
    }),
    ("mcp_audio", lambda v: {
        "messages": [{"role": "tool", "content": [{"type": "audio", "mimeType": "audio/wav", "data": v}]}],
    }),
    ("mcp_blob_resource", lambda v: {
        "messages": [{"role": "tool", "content": [
            {"type": "resource", "resource": {"uri": "file:///shot.png", "mimeType": "image/png", "blob": v}},
        ]}],
    }),
    ("gemini_compat_signature", lambda v: {
        "messages": [{"role": "assistant", "tool_calls": [
            {"id": "c1", "type": "function", "extra_content": {"google": {"thought_signature": v}},
             "function": {"name": "f", "arguments": "{}"}},
        ]}],
    }),
    ("openai_file_pdf", lambda v: {
        "messages": [{"role": "user", "content": [
            {"type": "file", "file": {"filename": "a.pdf", "file_data": f"data:application/pdf;base64,{v}"}},
        ]}],
    }),
    ("responses_input_file_pdf", lambda v: {
        "input": [{"role": "user", "content": [
            {"type": "input_file", "filename": "a.pdf", "file_data": f"data:application/pdf;base64,{v}"},
        ]}],
    }),
    ("image_generation_result", lambda v: {
        "input": [{"type": "image_generation_call", "id": "ig_1", "result": v}],
    }),
    ("computer_screenshot", lambda v: {
        "input": [{"type": "computer_call_output", "call_id": "c1",
                   "output": {"type": "computer_screenshot", "image_url": f"data:image/png;base64,{v}"}}],
    }),
    ("responses_input_audio_url", lambda v: {
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "audio_url": f"data:audio/mp3;base64,{v}"},
        ]}],
    }),
    ("openrouter_video_url", lambda v: {
        "messages": [{"role": "user", "content": [
            {"type": "video_url", "video_url": {"url": f"data:video/mp4;base64,{v}"}},
        ]}],
    }),
]


@pytest.mark.parametrize("name,builder", ROUND2_OPAQUE_SHAPES, ids=[x[0] for x in ROUND2_OPAQUE_SHAPES])
def test_round2_opaque_shapes_pass_with_random_blobs(conf, name, builder):
    blobs = _rand_blobs(seed=101, sizes=(400, 3000))

    async def go():
        async with Harness("block") as h:
            for b in blobs:
                r = await h.post(builder(b))
                assert r.status == 200, f"{name} falsely blocked: {r.text}"
            assert len(h.received) == len(blobs)
    run(go())


@pytest.mark.parametrize("name,builder", ROUND2_OPAQUE_SHAPES, ids=[x[0] for x in ROUND2_OPAQUE_SHAPES])
def test_round2_readable_secret_in_new_shapes_caught_in_all_modes(conf, name, builder):
    def payload(k: str):
        return builder(_pad(name) + f"AWS_ACCESS_KEY_ID={k}\n")

    async def go():
        # block
        k = fakekeys.aws_key()
        async with Harness("block") as h:
            r = await h.post(payload(k))
            assert r.status == 400, f"{name} block: {r.status}"
            assert h.received == [] and k not in r.text and k not in conf_text(conf)
        # redact
        k = fakekeys.aws_key()
        async with Harness("redact") as h:
            r = await h.post(payload(k))
            assert r.status == 200, f"{name} redact: {r.status}"
            sent = h.received[0].decode()
            assert "[REDACTED:aws_access_key_id:" in sent and k not in sent
            assert k not in conf_text(conf)
        # ask (timeout -> block)
        k = fakekeys.aws_key()
        async with Harness("ask", "--ask-timeout", "0.3") as h:
            r = await h.post(payload(k))
            assert r.status == 400, f"{name} ask: {r.status}"
            assert h.received == [] and k not in conf_text(conf)
        # observe
        k = fakekeys.aws_key()
        raw = json.dumps(payload(k)).encode()
        async with Harness("observe") as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200 and h.received == [raw]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert k not in conf_text(conf)
    run(go())


def test_round2_compact_name_eq_value_without_spaces_always_scanned(conf):
    """Encrypted-blob fields must use a strict alphabet check (base64/base64url + '.' + '=' padding only),
    so NAME=value without any spaces or tabs is always scanned and refused."""
    def compact(k: str) -> str:
        return ("a" * 200) + f"__AWS_ACCESS_KEY_ID={k}"

    builders = [
        lambda s: {"input": [{"type": "reasoning", "encrypted_content": s}]},
        lambda s: {"input": [{"type": "compaction", "id": "cmp_1", "encrypted_content": s}]},
        lambda s: {"input": [{"type": "compaction_summary", "encrypted_content": s}]},
        lambda s: {"messages": [{"role": "assistant", "content": [{"type": "thinking", "thinking": "ok", "signature": s}]}]},
        lambda s: {"messages": [{"role": "assistant", "content": [{"type": "redacted_thinking", "data": s}]}]},
        lambda s: {"messages": [{"role": "assistant", "content": [{"type": "web_search_result", "encrypted_content": s}]}]},
        lambda s: {"messages": [{"role": "assistant", "content": [{"type": "web_search_result_location", "encrypted_index": s}]}]},
        lambda s: {"messages": [{"role": "assistant", "content": [{"type": "encrypted_code_execution_result", "encrypted_stdout": s}]}]},
        lambda s: {"messages": [{"role": "assistant", "content": [{"type": "advisor_redacted_result", "encrypted_content": s}]}]},
        lambda s: {"messages": [{"role": "assistant", "tool_calls": [
            {"id": "c1", "type": "function", "extra_content": {"google": {"thought_signature": s}},
             "function": {"name": "f", "arguments": "{}"}}
        ]}]},
        lambda s: {"contents": [{"role": "model", "parts": [{"functionCall": {"name": "f", "args": {}}, "thoughtSignature": s}]}]},
    ]

    async def go():
        for mode in ("block", "redact", "ask"):
            async with Harness(mode, "--ask-timeout", "0.3") as h:
                for i, b in enumerate(builders):
                    k = fakekeys.aws_key()
                    r = await h.post(b(compact(k)))
                    if mode in ("block", "ask"):
                        assert r.status == 400, f"builder {i} in {mode}: expected 400, got {r.status}"
                        assert h.received == []
                    else:
                        assert r.status == 200, f"builder {i} in redact: expected 200, got {r.status}"
                        assert "[REDACTED:aws_access_key_id:" in h.received[-1].decode() and k not in h.received[-1].decode()
    run(go())


def test_round2_text_mimes_and_bare_field_names_never_skipped(conf):
    blob = _fake_b64(400)
    # 1. Text MIME types (data:text/..., text/*, application/json, image/svg+xml) are NEVER skipped
    text_mime_bodies = [
        {"messages": [{"role": "user", "content": [
            {"type": "file", "file": {"filename": "a.txt", "file_data": f"data:text/plain;base64,{blob}"}},
        ]}]},
        {"input": [{"role": "user", "content": [
            {"type": "input_file", "filename": "a.csv", "file_data": f"data:text/csv;base64,{blob}"},
        ]}]},
        {"messages": [{"role": "user", "content": [
            {"type": "file", "file": {"filename": "a.json", "file_data": f"data:application/json;base64,{blob}"}},
        ]}]},
        {"messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": blob}},
        ]}]},
        {"contents": [{"role": "user", "parts": [
            {"inlineData": {"mimeType": "text/plain", "data": blob}},
        ]}]},
        {"messages": [{"role": "tool", "content": [
            {"type": "image", "mimeType": "image/svg+xml", "data": blob},
        ]}]},
        {"messages": [{"role": "tool", "content": [
            {"type": "resource", "resource": {"uri": "file:///a.txt", "mimeType": "text/plain", "blob": blob}},
        ]}]},
    ]
    for i, body in enumerate(text_mime_bodies):
        segs = [s for _, s in scan.segments(body)]
        assert any(blob in s for s in segs), f"text-mime body {i} was wrongly skipped!"

    # 2. A field name alone (without the documented API shape) never skips anything
    bare_field_bodies = [
        {"messages": [{"role": "user", "content": {"encrypted_content": blob}}]},
        {"messages": [{"role": "user", "content": {"encrypted_index": blob}}]},
        {"messages": [{"role": "user", "content": {"encrypted_stdout": blob}}]},
        {"messages": [{"role": "user", "content": {"thought_signature": blob}}]},
        {"messages": [{"role": "user", "content": {"google": {"thought_signature": blob}}}]},
        {"messages": [{"role": "user", "content": {"file_data": f"data:application/pdf;base64,{blob}"}}]},
        {"messages": [{"role": "user", "content": {"result": blob}}]},
        {"messages": [{"role": "user", "content": {"blob": blob}}]},
        {"messages": [{"role": "user", "content": {"data": blob}}]},
    ]
    for i, body in enumerate(bare_field_bodies):
        segs = [s for _, s in scan.segments(body)]
        assert any(blob in s for s in segs), f"bare field body {i} was wrongly skipped!"

    # 3. End-to-end block check: base64-encoded secret inside data:text/plain;base64,... is caught
    k = fakekeys.aws_key()
    b64_secret = base64.b64encode((_pad("txt_b64") + f"AWS_ACCESS_KEY_ID={k}\n").encode()).decode("ascii")
    async def go():
        async with Harness("block") as h:
            r = await h.post({"messages": [{"role": "user", "content": [
                {"type": "file", "file": {"filename": "env.txt", "file_data": f"data:text/plain;base64,{b64_secret}"}},
            ]}]})
            assert r.status == 400 and h.received == []
            assert k not in r.text and k not in conf_text(conf)
    run(go())


@pytest.mark.skipif(not os.environ.get("LLM_GUARD_TEST_MODEL"), reason="set LLM_GUARD_TEST_MODEL to a model directory")
def test_round2_opaque_shapes_pass_with_real_model(conf):
    model = os.environ["LLM_GUARD_TEST_MODEL"]
    blobs = _rand_blobs(seed=2026, sizes=(400, 3000, 30000))

    async def go():
        async with Harness("block", "--model", model) as h:
            assert h.guard.model_ok
            expected = 0
            for name, builder in ROUND2_OPAQUE_SHAPES:
                for b in blobs:
                    r = await h.post(builder(b))
                    assert r.status == 200, f"real-model false alarm on {name}: {r.text}"
                    expected += 1
            assert len(h.received) == expected
            # Readable fake key in every new shape is still blocked by the real model
            for name, builder in ROUND2_OPAQUE_SHAPES:
                k = fakekeys.aws_key()
                r = await h.post(builder(_pad(name) + f"AWS_ACCESS_KEY_ID={k}\n"))
                assert r.status == 400, f"real-model missed readable secret in {name}"
            assert len(h.received) == expected
    run(go())


# ---------------------------------------------------------------------------
# Round 3: binary MIME types with bounded audio/media parameters
# ---------------------------------------------------------------------------

ROUND3_MIME_PARAM_SHAPES = [
    ("gem_inline_audio_param", lambda v: {
        "contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": "audio/pcm;rate=16000", "data": v}}]}],
    }),
    ("gem_inline_L16_param", lambda v: {
        "contents": [{"role": "user", "parts": [
            {"inlineData": {"mimeType": "audio/L16;codec=pcm;rate=24000", "data": v}},
        ]}],
    }),
    ("gem_inline_webm_param", lambda v: {
        "contents": [{"role": "user", "parts": [
            {"inlineData": {"mimeType": "audio/webm;codecs=opus", "data": v}},
        ]}],
    }),
    ("data_uri_webm_param", lambda v: {
        "input": [{"role": "user", "content": [
            {"type": "input_audio", "audio_url": f"data:audio/webm;codecs=opus;base64,{v}"},
        ]}],
    }),
]


@pytest.mark.parametrize("name,builder", ROUND3_MIME_PARAM_SHAPES, ids=[x[0] for x in ROUND3_MIME_PARAM_SHAPES])
def test_round3_mime_param_shapes_pass_with_random_blobs(conf, name, builder):
    blobs = _rand_blobs(seed=303, sizes=(400, 3000))

    async def go():
        async with Harness("block") as h:
            for b in blobs:
                r = await h.post(builder(b))
                assert r.status == 200, f"{name} falsely blocked: {r.text}"
            assert len(h.received) == len(blobs)
    run(go())


@pytest.mark.parametrize("name,builder", ROUND3_MIME_PARAM_SHAPES, ids=[x[0] for x in ROUND3_MIME_PARAM_SHAPES])
def test_round3_readable_secret_in_mime_param_shapes_caught_in_all_modes(conf, name, builder):
    def payload(k: str):
        return builder(_pad(name) + f"AWS_ACCESS_KEY_ID={k}\n")

    async def go():
        k = fakekeys.aws_key()
        async with Harness("block") as h:
            r = await h.post(payload(k))
            assert r.status == 400 and h.received == [] and k not in r.text and k not in conf_text(conf)
        k = fakekeys.aws_key()
        async with Harness("redact") as h:
            r = await h.post(payload(k))
            assert r.status == 200
            sent = h.received[0].decode()
            assert "[REDACTED:aws_access_key_id:" in sent and k not in sent and k not in conf_text(conf)
        k = fakekeys.aws_key()
        async with Harness("ask", "--ask-timeout", "0.3") as h:
            r = await h.post(payload(k))
            assert r.status == 400 and h.received == [] and k not in conf_text(conf)
        k = fakekeys.aws_key()
        raw = json.dumps(payload(k)).encode()
        async with Harness("observe") as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200 and h.received == [raw]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert k not in conf_text(conf)
    run(go())


def test_round3_mime_param_validation_and_scanned_cases(conf):
    blob = _fake_b64(400)

    # Valid parameterized binary MIME types (quoted, spaced, mixed-case, up to 4 params, audio/L16, data URI)
    allowed_mimes = [
        "audio/pcm;rate=16000",
        "audio/pcm; rate=16000",
        "audio/L16;codec=pcm;rate=24000",
        'audio/L16; CODEC="pcm"; Rate=24000; Channels=2; BITRATE=768000',
        'audio/webm; codecs="opus"',
        'audio/mp4; codecs="mp4a.40.2"; rate=48000; channels=2; bitrate=128000',
        "audio/ogg;codecs=vorbis,opus",
    ]
    for mime in allowed_mimes:
        assert scan._is_binary_mime(mime), f"should be binary MIME: {mime}"
        assert scan._is_binary_mime(mime, prefixes=("audio/",)), f"should match audio prefix: {mime}"
        body = {"contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": mime, "data": blob}}]}]}
        segs = [s for _, s in scan.segments(body)]
        assert not any(blob in s for s in segs), f"valid binary MIME was scanned: {mime}"
        uri_body = {"input": [{"role": "user", "content": [
            {"type": "input_audio", "audio_url": f"data:{mime};base64,{blob}"},
        ]}]}
        segs_uri = [s for _, s in scan.segments(uri_body)]
        assert not any(blob in s for s in segs_uri), f"valid binary data URI was scanned: {mime}"

    # Text types with parameters, unknown parameter names, >4 parameters, over-long or malformed values -> MUST be scanned
    rejected_mimes = [
        "text/plain;rate=1",
        "text/csv;codecs=utf8",
        "application/json;rate=1",
        "application/xml;rate=1",
        "image/svg+xml;rate=1",
        "audio/pcm;name=clip.pcm",
        "application/pdf;name=a.pdf",
        "audio/webm;charset=utf-8",
        "audio/pcm;rate=12345678901234567",        # 17 chars (max 16)
        'audio/webm;codecs="12345678901234567"',   # 17 chars quoted
        "audio/pcm;rate=",                         # empty value
        'audio/pcm;rate=""',                       # empty quoted value
        "audio/pcm;rate=16000;",                   # trailing semicolon
        "audio/pcm;rate=16_000",                   # underscore disallowed in value
        "audio/pcm;codec=pcm;rate=16000;channels=1;bitrate=256;rate=8000",  # 5 params (max 4)
    ]
    for mime in rejected_mimes:
        assert not scan._is_binary_mime(mime), f"must NOT be treated as binary MIME: {mime}"
        body = {"contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": mime, "data": blob}}]}]}
        segs = [s for _, s in scan.segments(body)]
        assert any(blob in s for s in segs), f"rejected MIME was wrongly skipped: {mime}"
        uri_body = {"input": [{"role": "user", "content": [
            {"type": "input_file", "filename": "x.bin", "file_data": f"data:{mime};base64,{blob}"},
        ]}]}
        segs_uri = [s for _, s in scan.segments(uri_body)]
        assert any(blob in s for s in segs_uri), f"rejected data URI MIME was wrongly skipped: {mime}"

    # End-to-end block check: base64-encoded secret inside text type with param, unknown param, and over-long value
    async def go():
        seen_keys = []
        async with Harness("block") as h:
            for mime in ("text/plain;rate=1", "application/json;rate=1", "audio/pcm;name=clip.pcm",
                         "audio/pcm;rate=12345678901234567"):
                k = fakekeys.aws_key()
                seen_keys.append(k)
                b64_sec = base64.b64encode((_pad("r3") + f"AWS_ACCESS_KEY_ID={k}\n").encode()).decode("ascii")
                r = await h.post({"contents": [{"role": "user", "parts": [
                    {"inlineData": {"mimeType": mime, "data": b64_sec}},
                ]}]})
                assert r.status == 400, f"expected 400 for inlineData mime={mime}, got {r.status}"
                r2 = await h.post({"input": [{"role": "user", "content": [
                    {"type": "input_file", "filename": "f", "file_data": f"data:{mime};base64,{b64_sec}"},
                ]}]})
                assert r2.status == 400, f"expected 400 for data URI mime={mime}, got {r2.status}"
                assert k not in r.text and k not in r2.text
            assert h.received == []
            cfg_txt = conf_text(conf)
            assert all(sec not in cfg_txt for sec in seen_keys)
    run(go())


@pytest.mark.skipif(not os.environ.get("LLM_GUARD_TEST_MODEL"), reason="set LLM_GUARD_TEST_MODEL to a model directory")
def test_round3_mime_param_shapes_pass_with_real_model(conf):
    model = os.environ["LLM_GUARD_TEST_MODEL"]
    blobs = _rand_blobs(seed=20263, sizes=(400, 3000, 30000))

    async def go():
        async with Harness("block", "--model", model) as h:
            assert h.guard.model_ok
            expected = 0
            for name, builder in ROUND3_MIME_PARAM_SHAPES:
                for b in blobs:
                    r = await h.post(builder(b))
                    assert r.status == 200, f"real-model false alarm on {name}: {r.text}"
                    expected += 1
            assert len(h.received) == expected
            # Readable fake key in every shape is still blocked by the real model
            for name, builder in ROUND3_MIME_PARAM_SHAPES:
                k = fakekeys.aws_key()
                r = await h.post(builder(_pad(name) + f"AWS_ACCESS_KEY_ID={k}\n"))
                assert r.status == 400, f"real-model missed readable secret in {name}"
            # Text MIME with param, unknown param, and over-long param value remain scanned and blocked
            for mime in ("text/plain;rate=1", "application/json;rate=1", "audio/pcm;name=a.pcm",
                         "audio/pcm;rate=12345678901234567"):
                k = fakekeys.aws_key()
                b64_sec = base64.b64encode((_pad("r3m") + f"AWS_ACCESS_KEY_ID={k}\n").encode()).decode("ascii")
                r = await h.post({"contents": [{"role": "user", "parts": [
                    {"inlineData": {"mimeType": mime, "data": b64_sec}},
                ]}]})
                assert r.status == 400, f"real-model missed base64 secret for mime={mime}"
            assert len(h.received) == expected
    run(go())
