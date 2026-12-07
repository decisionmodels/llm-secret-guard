"""What the guard writes to disk: no values, no plain hashes, private modes, versioned and rotated files."""
import asyncio
import hashlib
import hmac
import json
import os
import stat

from llm_secret_guard import proxy, scan

import fakekeys
from harness import Harness, conf_text


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def test_log_and_cache_hold_neither_value_nor_plain_sha256(conf):
    key = fakekeys.aws_key()
    body = fakekeys.tool_result_body(key)
    segment = body["messages"][2]["content"][0]["content"]

    async def go():
        async with Harness("block") as h:
            assert (await h.post(body)).status == 400
            salt = open(os.path.join(conf, "salt"), "rb").read()
            text = conf_text(conf)
            assert text.strip(), "expected log and cache files"
            for needle in (key, hashlib.sha256(key.encode()).hexdigest(), hashlib.sha256(segment.encode()).hexdigest(),
                           hashlib.sha256(segment.encode()).digest().hex()):
                assert needle not in text
            # the cache is keyed by the salted HMAC instead
            assert hmac.new(salt, segment.encode(), hashlib.sha256).hexdigest() in text
            assert h.guard.scanner.seg_key(segment) == hmac.new(salt, segment.encode(), hashlib.sha256).hexdigest()
    asyncio.run(go())


def test_seg_key_depends_on_the_salt():
    a, b = scan.Scanner(salt=b"a" * 16), scan.Scanner(salt=b"b" * 16)
    assert a.seg_key("same text") != b.seg_key("same text")
    assert a.seg_key("same text") == a.seg_key("same text")
    assert a.seg_key("same text") != hashlib.sha256(b"same text").hexdigest()


def test_files_are_private(conf):
    async def go():
        async with Harness("block") as h:
            await h.post(fakekeys.tool_result_body(fakekeys.github_token()))
            assert mode(conf) == 0o700
            names = os.listdir(conf)
            assert "salt" in names and "guard.log.jsonl" in names and any(n.startswith("scan-cache-") for n in names)
            for n in names:
                assert mode(os.path.join(conf, n)) == 0o600, n
    asyncio.run(go())


def test_existing_open_files_are_tightened(conf):
    os.makedirs(conf, mode=0o755)
    log = os.path.join(conf, "guard.log.jsonl")
    open(log, "w").close()
    os.chmod(log, 0o644)

    async def go():
        async with Harness("block") as h:
            await h.post(fakekeys.clean_body())
            assert mode(log) == 0o600
            assert mode(conf) == 0o700
    asyncio.run(go())


def test_cache_filename_tracks_rules_model_and_threshold(monkeypatch):
    base = scan.cache_filename("", 0.5)
    assert scan.CACHE_FORMAT in base and scan.detect.RULES_VERSION in base and "t0.5" in base
    assert scan.cache_filename("", 0.7) != base
    assert scan.cache_filename("mabc123", 0.5) != base
    monkeypatch.setattr(scan.detect, "RULES_VERSION", "other")
    assert scan.cache_filename("", 0.5) != base


def test_old_unsalted_caches_are_removed_and_never_loaded(conf):
    os.makedirs(conf, mode=0o700)
    plain = hashlib.sha256(b"some segment").hexdigest()
    old = os.path.join(conf, "scan-cache-rules.jsonl")
    with open(old, "w") as f:
        f.write(json.dumps({"h": plain, "hits": []}) + "\n")

    async def go():
        async with Harness("block") as h:
            assert not os.path.exists(old)
            assert plain not in h.guard.scanner.cache
    asyncio.run(go())


def test_model_hash_and_threshold_change_the_cache_file(conf):
    async def names(*extra):
        async with Harness("block", *extra) as h:
            return os.path.basename(h.guard.scanner.cache_path)
    a = asyncio.run(names())
    b = asyncio.run(names("--threshold", "0.8"))
    assert a != b


def test_cache_and_log_rotate(tmp_path):
    cache = str(tmp_path / "c.jsonl")
    sc = scan.Scanner(salt=b"s" * 16, cache_path=cache, max_file_bytes=2000)
    for i in range(200):
        sc.put(sc.seg_key(f"segment number {i}"), [])
    assert os.path.exists(cache + ".1")
    assert os.path.getsize(cache) <= 2000 + 200
    assert mode(cache) == 0o600
    log = str(tmp_path / "l.jsonl")
    for i in range(100):
        scan.append_line(log, json.dumps({"i": i, "pad": "x" * 50}) + "\n", max_bytes=1000)
    assert os.path.exists(log + ".1") and os.path.getsize(log) <= 1100 and mode(log) == 0o600


def test_explain_is_hidden_and_its_context_stays_out_of_messages(conf, capsys):
    try:
        proxy.build(["--help"])
    except SystemExit:
        pass
    assert "--explain" not in capsys.readouterr().out
    key = fakekeys.aws_key()

    async def go():
        async with Harness("block", "--explain") as h:
            h.guard.console = True
            r = await h.post(fakekeys.tool_result_body(key, marker="CONTEXTMARKER"))
            assert r.status == 400
            assert "CONTEXTMARKER" not in r.text
            assert key not in r.text
    asyncio.run(go())
    err = capsys.readouterr().err
    assert "CONTEXTMARKER" not in err and key not in err
    assert "CONTEXTMARKER" not in "".join(
        open(os.path.join(conf, n)).read() for n in os.listdir(conf) if n.startswith("scan-cache"))


def test_no_hashlib_on_segments_outside_scanner():
    for mod in (scan, proxy):
        src = open(mod.__file__).read()
        assert "hashlib.sha256(s.encode" not in src
