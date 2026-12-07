"""Failure behaviour: unscannable bodies, scanner crashes, decompression cap."""
import asyncio
import gzip
import json

import pytest

import fakekeys
from harness import Harness, conf_text

MSG_UNSCANNABLE = "llm-secret-guard: request body could not be scanned, not sent"
MSG_SCANNER = "llm-secret-guard: scanner error, request not sent"
UNSCANNABLE_BODIES = {
    "multipart": (b"--b\r\nContent-Disposition: form-data; name=x\r\n\r\nhello there\r\n--b--\r\n", "multipart/form-data; boundary=b"),
    "not-json": (b"just some plain text body", "text/plain"),
    "broken-json": (b'{"messages": [', "application/json"),
    "non-utf8-json": (b'{"messages": [{"content": "\xff\xfe\xfd broken"}]}', "application/json"),
    "bad-gzip": (b"this is not gzip", "application/json"),
}


def run(coro):
    return asyncio.run(coro)


async def send(h, name):
    data, ctype = UNSCANNABLE_BODIES[name]
    headers = {"Content-Type": ctype}
    if name == "bad-gzip":
        headers["Content-Encoding"] = "gzip"
    return await h.post(data=data, headers=headers)


@pytest.mark.parametrize("mode", ["block", "redact", "ask"])
@pytest.mark.parametrize("name", sorted(UNSCANNABLE_BODIES))
def test_unscannable_body_fails_closed(conf, mode, name):
    async def go():
        async with Harness(mode, "--ask-timeout", "0.3") as h:
            r = await send(h, name)
            assert r.status == 400
            assert MSG_UNSCANNABLE in r.text
            assert h.received == []
            warn = [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
            assert warn and warn[0]["level"] == "warn"
    run(go())


@pytest.mark.parametrize("name", sorted(UNSCANNABLE_BODIES))
def test_allow_unscannable_forwards_with_warning(conf, name):
    async def go():
        async with Harness("block", "--allow-unscannable") as h:
            r = await send(h, name)
            assert r.status == 200
            assert len(h.received) == 1
            warn = [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
            assert warn and warn[0]["level"] == "warn" and warn[0]["action"] == "forwarded-unscanned"
    run(go())


def test_observe_always_forwards_unscannable(conf):
    async def go():
        async with Harness("observe") as h:
            assert (await send(h, "not-json")).status == 200
            assert len(h.received) == 1
    run(go())


def test_empty_body_is_not_unscannable(conf):
    async def go():
        async with Harness("block") as h:
            r = await h.post(data=b"", headers={"Content-Type": "application/json"})
            assert r.status == 200
            assert not [d for d in h.log_lines() if d.get("msg") == "unscannable body"]
    run(go())


@pytest.mark.parametrize("prefix", [b"\xef\xbb\xbf", b"  \n\t", b"\xef\xbb\xbf \r\n"])
def test_bom_and_leading_whitespace_are_still_scanned(conf, prefix):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("block") as h:
            r = await h.post(data=prefix + json.dumps(fakekeys.tool_result_body(key)).encode(),
                             headers={"Content-Type": "application/json"})
            assert r.status == 400
            assert "llm-secret-guard blocked" in r.text
            assert h.received == []
    run(go())


def test_top_level_json_array_does_not_crash(conf):
    async def go():
        async with Harness("block") as h:
            r = await h.post(data=b'[{"role": "user", "content": "hello hello hello"}]', headers={"Content-Type": "application/json"})
            assert r.status == 200
    run(go())


@pytest.mark.parametrize("mode", ["block", "redact", "ask"])
def test_scanner_crash_returns_502_and_logs_class_only(conf, mode):
    key = fakekeys.aws_key()

    async def go():
        async with Harness(mode) as h:
            def boom(*a, **k):
                raise RuntimeError("SECRETMSG " + key)
            h.guard.scanner.scan = boom
            r = await h.post(fakekeys.tool_result_body(key))
            assert r.status == 502
            assert MSG_SCANNER in r.text
            assert "SECRETMSG" not in r.text and key not in r.text
            assert h.received == []
            err = [d for d in h.log_lines() if d.get("msg") == "scanner error"]
            assert err and err[0]["level"] == "error" and err[0]["error"] == "RuntimeError"
            assert "SECRETMSG" not in conf_text(conf) and key not in conf_text(conf)
    run(go())


def test_scanner_crash_in_observe_still_forwards(conf):
    key = fakekeys.aws_key()

    async def go():
        async with Harness("observe") as h:
            def boom(*a, **k):
                raise ValueError("nope")
            h.guard.scanner.scan = boom
            r = await h.post(fakekeys.tool_result_body(key))
            assert r.status == 200 and len(h.received) == 1
            await h.wait_log(lambda d: d.get("msg") == "observe scan error")
    run(go())


def big_body(n=200_000):
    return json.dumps({"messages": [{"role": "user", "content": "x" * n}]}).encode()


@pytest.mark.parametrize("mode", ["block", "redact", "ask"])
def test_decompression_cap_returns_413(conf, mode):
    async def go():
        async with Harness(mode, "--max-decompressed-mb", "0.05") as h:
            r = await h.post(data=gzip.compress(big_body()), headers={"Content-Encoding": "gzip", "Content-Type": "application/json"})
            assert r.status == 413
            assert MSG_UNSCANNABLE in r.text
            assert h.received == []
    run(go())


def test_decompression_cap_allows_normal_bodies(conf):
    async def go():
        async with Harness("block", "--max-decompressed-mb", "1") as h:
            r = await h.post(data=gzip.compress(big_body(1000)), headers={"Content-Encoding": "gzip", "Content-Type": "application/json"})
            assert r.status == 200 and len(h.received) == 1
    run(go())


def test_gzip_and_zstd_bodies_are_scanned(conf):
    zstandard = pytest.importorskip("zstandard")
    key = fakekeys.aws_key()
    raw = json.dumps(fakekeys.tool_result_body(key)).encode()

    async def go():
        async with Harness("block") as h:
            for enc, blob in (("gzip", gzip.compress(raw)), ("zstd", zstandard.ZstdCompressor().compress(raw))):
                r = await h.post(data=blob, headers={"Content-Encoding": enc, "Content-Type": "application/json"})
                assert r.status == 400, enc
            assert h.received == []
    run(go())


def test_zstd_cap(conf):
    zstandard = pytest.importorskip("zstandard")

    async def go():
        async with Harness("block", "--max-decompressed-mb", "0.05") as h:
            r = await h.post(data=zstandard.ZstdCompressor().compress(big_body()),
                             headers={"Content-Encoding": "zstd", "Content-Type": "application/json"})
            assert r.status == 413 and h.received == []
    run(go())
