"""End-to-end behaviour of the four modes against a mock upstream (fake keys built at runtime, pattern-only)."""
import asyncio
import json
import os

import pytest

import fakekeys
from harness import Harness, conf_text


def run(coro):
    return asyncio.run(coro)


def test_clean_request_is_forwarded_in_block_mode(conf):
    async def go():
        async with Harness("block") as h:
            r = await h.post(fakekeys.clean_body())
            assert r.status == 200
            assert len(h.received) == 1
    run(go())


def test_block_refuses_and_upstream_sees_nothing(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("block") as h:
            r = await h.post(fakekeys.tool_result_body(key))
            assert r.status == 400
            assert "llm-secret-guard blocked" in r.text
            assert key not in r.text
            assert h.received == []
            # the same request again is served from the cache and still blocked
            assert (await h.post(fakekeys.tool_result_body(key))).status == 400
            assert h.received == []
    run(go())


def test_block_message_has_provider_shape(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("block", upstream="anthropic") as h:
            r = await h.post(fakekeys.tool_result_body(key), path="/anthropic/v1/messages")
            assert r.status == 400
            assert r.json()["type"] == "error" and r.json()["error"]["type"] == "invalid_request_error"
        async with Harness("block") as h:
            r = await h.post(fakekeys.tool_result_body(key))
            assert r.json()["error"]["code"] == "secret_detected"
    run(go())


def test_redact_replaces_the_secret(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("redact") as h:
            r = await h.post(fakekeys.tool_result_body(key))
            assert r.status == 200
            assert len(h.received) == 1
            up = h.received[0].decode()
            assert "[REDACTED:aws_access_key_id:" in up
            assert key not in up
            assert "DEBUG=1" in up  # the rest of the text is untouched
    run(go())


def test_observe_forwards_unchanged_and_logs_without_the_value(conf):
    key = fakekeys.aws_key()
    body = json.dumps(fakekeys.tool_result_body(key)).encode()

    async def go():
        async with Harness("observe") as h:
            r = await h.post(data=body, headers={"Content-Type": "application/json"})
            assert r.status == 200
            assert h.received == [body]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert key not in conf_text(conf)
    run(go())


def test_ask_times_out_to_block(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("ask", "--ask-timeout", "0.3") as h:
            r = await h.post(fakekeys.tool_result_body(key))
            assert r.status == 400
            assert h.received == []
    run(go())


def test_ask_approve_with_token_and_host(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("ask", "--ask-timeout", "20") as h:
            task = asyncio.create_task(h.post(fakekeys.tool_result_body(key)))
            pid = None
            for _ in range(100):
                pending = (await h.request("GET", "/_guard/")).json()["pending"]
                if pending:
                    pid = pending[0]["id"]
                    break
                await asyncio.sleep(0.05)
            assert pid
            path = f"/_guard/approve/{pid}"
            assert (await h.request("POST", path)).status == 403  # no token
            assert (await h.request("POST", path + "?token=wrong")).status == 403
            assert (await h.request("POST", path, headers={"X-Guard-Token": h.guard.token, "Host": "evil.example"})).status == 403
            assert (await h.request("POST", path, headers={"X-Guard-Token": h.guard.token})).status == 200
            r = await asyncio.wait_for(task, 10)
            assert r.status == 200
            assert len(h.received) == 1
    run(go())


def test_ask_approve_token_as_query(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("ask", "--ask-timeout", "20") as h:
            task = asyncio.create_task(h.post(fakekeys.tool_result_body(key)))
            for _ in range(100):
                pending = (await h.request("GET", "/_guard/")).json()["pending"]
                if pending:
                    break
                await asyncio.sleep(0.05)
            r = await h.request("POST", f"/_guard/approve/{pending[0]['id']}?token={h.guard.token}",
                                headers={"Host": f"localhost:{h.port}"})
            assert r.status == 200
            assert (await asyncio.wait_for(task, 10)).status == 200
    run(go())


def test_guard_endpoints_reject_foreign_host_header(conf):
    async def go():
        async with Harness("block") as h:
            assert (await h.request("GET", "/_guard/")).status == 200
            assert (await h.request("GET", "/_guard/", headers={"Host": f"localhost:{h.port}"})).status == 200
            assert (await h.request("GET", "/_guard/", headers={"Host": "evil.example"})).status == 403
            assert (await h.request("GET", "/_guard/", headers={"Host": f"evil.example:{h.port}"})).status == 403
            assert (await h.request("GET", "/_guard/", headers={"Host": "127.0.0.1:1"})).status == 403
    run(go())


@pytest.mark.skipif(not os.environ.get("LLM_GUARD_TEST_MODEL"), reason="set LLM_GUARD_TEST_MODEL to a model directory")
def test_with_model_blocks_secret_and_forwards_clean(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("block", "--model", os.environ["LLM_GUARD_TEST_MODEL"]) as h:
            assert h.guard.model_ok
            assert (await h.post(fakekeys.clean_body())).status == 200
            r = await h.post(fakekeys.tool_result_body(key))
            assert r.status == 400
            assert len(h.received) == 1  # only the clean request got through
    run(go())
