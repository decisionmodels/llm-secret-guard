"""Regression tests for cold_chars deferral bypass on parallel tool results (>60 KB unseen text, >4 new items).

All credentials are synthetic fake values generated at runtime; all requests target the local in-process mock server.
"""
import asyncio
import json

import pytest

import fakekeys
from harness import Harness, conf_text
from llm_secret_guard import __version__, proxy, scan


def run(coro):
    return asyncio.run(coro)


def _pad(tag: str, n: int = 11_500) -> str:
    """Clean, low-entropy filler text (no secret candidates) of at least `n` characters."""
    line = f"log line for {tag}: status ok, processed items cleanly.\n"
    return (line * ((n // len(line)) + 2))[:n]


def chat_completions_parallel_tools(secret: str, n_tools: int = 6, per_tool: int = 11_500):
    """OpenAI Chat Completions body with n_tools (>4) parallel tool messages totaling >60 KB unseen text.
    The fake secret sits in the FIRST tool result (outside tail=4)."""
    calls = [{"id": f"call_{i}", "type": "function", "function": {"name": "read_file", "arguments": f'{{"path":"f{i}.txt"}}'}}
             for i in range(n_tools)]
    msgs = [
        {"role": "system", "content": "You are a helpful coding assistant."},
        {"role": "user", "content": "Inspect all configuration files in parallel."},
        {"role": "assistant", "content": None, "tool_calls": calls},
    ]
    for i in range(n_tools):
        body = _pad(f"chat_tool_{i}", per_tool)
        if i == 0:
            body = f"AWS_ACCESS_KEY_ID={secret}\n" + body
        msgs.append({"role": "tool", "tool_call_id": f"call_{i}", "content": body})
    return {"model": "gpt-5", "messages": msgs}


def responses_api_parallel_tools(secret: str, n_tools: int = 6, per_tool: int = 11_500):
    """OpenAI Responses API body with n_tools (>4) function_call_output items totaling >60 KB unseen text.
    The fake secret sits in the FIRST function_call_output (outside tail=4)."""
    items = [
        {"type": "message", "role": "user", "content": "Read all configuration files in parallel."},
    ]
    for i in range(n_tools):
        out = _pad(f"resp_tool_{i}", per_tool)
        if i == 0:
            out = f"AWS_ACCESS_KEY_ID={secret}\n" + out
        items.append({"type": "function_call_output", "call_id": f"call_{i}", "output": out})
    return {"model": "gpt-5", "instructions": "You are a helpful coding assistant.", "input": items}


def gemini_parallel_contents(secret: str, n_items: int = 6, per_item: int = 11_500):
    """Gemini generateContent body with n_items (>4) contents items totaling >60 KB unseen text.
    The fake secret sits in the FIRST tool response item (outside tail=4)."""
    contents = [{"role": "user", "parts": [{"text": "Read all files in parallel."}]}]
    for i in range(n_items):
        out = _pad(f"gemini_item_{i}", per_item)
        if i == 0:
            out = f"AWS_ACCESS_KEY_ID={secret}\n" + out
        contents.append({
            "role": "user",
            "parts": [{"functionResponse": {"name": "read_file", "response": {"output": out}}}],
        })
    return {"systemInstruction": {"parts": [{"text": "You are a coding assistant."}]}, "contents": contents}


def anthropic_single_message_parallel_tool_results(secret: str, n_tools: int = 6, per_tool: int = 11_500):
    """Anthropic Messages body with 6 parallel tool_result blocks in one user message totaling >60 KB."""
    blocks = []
    for i in range(n_tools):
        out = _pad(f"anth_block_{i}", per_tool)
        if i == 0:
            out = f"AWS_ACCESS_KEY_ID={secret}\n" + out
        blocks.append({"type": "tool_result", "tool_use_id": f"tu_{i}", "content": out})
    return {
        "model": "claude-sonnet",
        "system": "You are a coding assistant.",
        "messages": [
            {"role": "user", "content": "Read files in parallel."},
            {"role": "assistant", "content": [{"type": "tool_use", "id": f"tu_{i}", "name": "Read", "input": {"path": f"f{i}"}}
                                              for i in range(n_tools)]},
            {"role": "user", "content": blocks},
        ],
    }


def anthropic_multi_message_parallel_tool_results(secret: str, n_tools: int = 6, per_tool: int = 11_500):
    """Anthropic Messages body with 6 separate user/tool_result messages totaling >60 KB unseen text."""
    msgs = [{"role": "user", "content": "Read files across turns."}]
    for i in range(n_tools):
        out = _pad(f"anth_msg_{i}", per_tool)
        if i == 0:
            out = f"AWS_ACCESS_KEY_ID={secret}\n" + out
        msgs.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"tu_{i}", "content": out}]})
    return {"model": "claude-sonnet", "system": "You are a coding assistant.", "messages": msgs}


API_BUILDERS = [
    ("chat_completions", chat_completions_parallel_tools, "/openai/v1/chat/completions"),
    ("responses_api", responses_api_parallel_tools, "/openai/v1/responses"),
    ("gemini_contents", gemini_parallel_contents, "/gemini/v1beta/models/gemini:generateContent"),
    ("anthropic_single_msg", anthropic_single_message_parallel_tool_results, "/anthropic/v1/messages"),
    ("anthropic_multi_msg", anthropic_multi_message_parallel_tool_results, "/anthropic/v1/messages"),
]


def test_version_constant_is_0_3_1():
    assert __version__ == "0.3.1"


@pytest.mark.parametrize("mode", ["observe", "block", "redact", "ask"])
def test_default_cold_chars_is_zero(conf, mode):
    _, guard, args = proxy.build(["--mode", mode, "--no-cache-file"])
    assert args.cold_chars == 0
    assert guard.cold_chars == 0


@pytest.mark.parametrize("bad_args", [["--cold-chars", "-1"], ["--sync-tail", "-1"]])
def test_negative_cold_options_are_rejected(bad_args):
    with pytest.raises(SystemExit):
        proxy.build(bad_args)


def test_scanner_ignores_negative_cold_chars():
    key = fakekeys.aws_key()
    body = chat_completions_parallel_tools(key)
    sc = scan.Scanner(salt=b"s" * 16)
    findings, stats = sc.scan(body, cold_chars=-1, tail=4)
    assert findings and any(f.cls == "aws_access_key_id" for f in findings)
    assert "deferred" not in stats


@pytest.mark.parametrize("name,builder,path", API_BUILDERS, ids=[x[0] for x in API_BUILDERS])
def test_parallel_tool_results_over_60k_blocked_in_block_mode(conf, name, builder, path):
    key = fakekeys.aws_key()
    body = builder(key)
    assert len(json.dumps(body)) > 65_000

    async def go():
        upstream = path.strip("/").split("/")[0]
        async with Harness("block", upstream=upstream) as h:
            r = await h.post(body, path=path)
            assert r.status == 400, f"{name}: expected 400, got {r.status}"
            assert "llm-secret-guard blocked" in r.text
            assert key not in r.text
            assert h.received == []
            assert key not in conf_text(conf)
            req_logs = [d for d in h.log_lines() if d.get("msg") == "request"]
            assert req_logs and req_logs[0]["action"] == "blocked"
            assert "deferred_segments" not in req_logs[0]
    run(go())


@pytest.mark.parametrize("name,builder,path", API_BUILDERS, ids=[x[0] for x in API_BUILDERS])
def test_parallel_tool_results_over_60k_redacted_in_redact_mode(conf, name, builder, path):
    key = fakekeys.aws_key()
    body = builder(key)

    async def go():
        upstream = path.strip("/").split("/")[0]
        async with Harness("redact", upstream=upstream) as h:
            r = await h.post(body, path=path)
            assert r.status == 200, f"{name}: expected 200, got {r.status}"
            assert len(h.received) == 1
            sent = h.received[0].decode()
            assert "[REDACTED:aws_access_key_id:" in sent
            assert key not in sent
            assert key not in conf_text(conf)
    run(go())


@pytest.mark.parametrize("name,builder,path", API_BUILDERS, ids=[x[0] for x in API_BUILDERS])
def test_parallel_tool_results_over_60k_held_in_ask_mode(conf, name, builder, path):
    key = fakekeys.aws_key()
    body = builder(key)

    async def go():
        upstream = path.strip("/").split("/")[0]
        # timeout -> auto-block, upstream never sees the secret
        async with Harness("ask", "--ask-timeout", "0.3", upstream=upstream) as h:
            r = await h.post(body, path=path)
            assert r.status == 400, f"{name}: expected 400 on ask timeout, got {r.status}"
            assert h.received == []
            assert key not in conf_text(conf)

        # explicit approval -> forwarded only after valid token
        async with Harness("ask", "--ask-timeout", "20", upstream=upstream) as h:
            task = asyncio.create_task(h.post(body, path=path))
            pid = None
            for _ in range(100):
                pending = (await h.request("GET", "/_guard/")).json()["pending"]
                if pending:
                    pid = pending[0]["id"]
                    break
                await asyncio.sleep(0.05)
            assert pid, f"{name}: request was not held for approval"
            assert h.received == []
            app_resp = await h.request("POST", f"/_guard/approve/{pid}", headers={"X-Guard-Token": h.guard.token})
            assert app_resp.status == 200
            r = await asyncio.wait_for(task, 10)
            assert r.status == 200
            assert len(h.received) == 1
    run(go())


@pytest.mark.parametrize("name,builder,path", [API_BUILDERS[0], API_BUILDERS[1]],
                         ids=["chat_completions", "responses_api"])
def test_parallel_tool_results_over_60k_still_logged_in_observe_mode(conf, name, builder, path):
    key = fakekeys.aws_key()
    body = builder(key)
    raw = json.dumps(body).encode()

    async def go():
        upstream = path.strip("/").split("/")[0]
        async with Harness("observe", upstream=upstream) as h:
            r = await h.post(data=raw, path=path, headers={"Content-Type": "application/json"})
            assert r.status == 200
            assert h.received == [raw]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert key not in conf_text(conf)
    run(go())


def test_explicit_opt_in_cold_chars_defers_and_logs_without_leaking_value(conf):
    """Explicit --cold-chars 60000 reproduces the opt-in background-history behaviour and logs safely."""
    key = fakekeys.aws_key()
    body = chat_completions_parallel_tools(key)

    async def go():
        async with Harness("block", "--cold-chars", "60000", "--sync-tail", "4", upstream="openai") as h:
            r = await h.post(body, path="/openai/v1/chat/completions")
            assert r.status == 200
            assert len(h.received) == 1
            hist = await h.wait_log(lambda d: d.get("action") == "history-observed")
            assert hist[0]["findings"][0]["class"] == "aws_access_key_id"
            assert key not in conf_text(conf)
    run(go())


def test_cold_chars_startup_warning_printed_only_for_enforcing_opt_in(conf, monkeypatch, capsys):
    monkeypatch.setattr(proxy.web, "run_app", lambda *a, **k: None)

    proxy.main(["--mode", "block", "--no-cache-file"])
    assert "--cold-chars=" not in capsys.readouterr().err

    proxy.main(["--mode", "observe", "--cold-chars", "60000", "--no-cache-file"])
    assert "--cold-chars=" not in capsys.readouterr().err

    for mode in ("block", "redact", "ask"):
        proxy.main(["--mode", mode, "--cold-chars", "60000", "--sync-tail", "4", "--no-cache-file"])
        err = capsys.readouterr().err
        assert f"--cold-chars=60000 is enabled in {mode} mode" in err
        assert "parallel tool" in err
