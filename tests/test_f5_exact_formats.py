"""Regression tests for F5 (KNOWN_FORMAT_FLOOR / model overruling exact vendor key formats).

All credentials are synthetic fake values generated at runtime; all requests target the local in-process mock server.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
import secrets
import struct
import textwrap
import uuid

import pytest

import fakekeys
from harness import Harness, conf_text
from llm_secret_guard import detect, proxy, scan


def run(coro):
    return asyncio.run(coro)


class ZeroScorer:
    """Stub scorer simulating an ONNX model that scores every candidate 0.001 (worst-case F5 overrule)."""
    ok = True

    def score(self, windows):
        return [0.001] * len(windows)


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _openai_proj_key() -> str:
    return "sk-proj-" + _rand(fakekeys.ALNUM, 48)


def _openai_t3_key() -> str:
    return "sk-proj-" + _rand(fakekeys.ALNUM, 20) + "T3BlbkFJ" + _rand(fakekeys.ALNUM, 20)


def _anthropic_key() -> str:
    return "sk-ant-api03-" + _rand(fakekeys.ALNUM, 90)


def _gcp_key(trailing_hyphen: bool = False) -> str:
    tail = _rand(fakekeys.ALNUM, 34) + ("-" if trailing_hyphen else _rand(fakekeys.ALNUM, 1))
    return "AIza" + tail


def _gitlab_key(trailing_hyphen: bool = False) -> str:
    tail = _rand(fakekeys.ALNUM, 19) + ("-" if trailing_hyphen else _rand(fakekeys.ALNUM, 1))
    return "glpat-" + tail


def _stripe_live_key() -> str:
    return "sk_live_" + _rand(fakekeys.ALNUM, 32)


def _telegram_key(trailing_hyphen: bool = False) -> str:
    tail = _rand(fakekeys.ALNUM, 32) + ("-" if trailing_hyphen else _rand(fakekeys.ALNUM, 1))
    return _rand("0123456789", 9) + ":AA" + tail


def _sendgrid_key(trailing_hyphen: bool = False) -> str:
    tail = _rand(fakekeys.ALNUM, 42) + ("-" if trailing_hyphen else _rand(fakekeys.ALNUM, 1))
    return "SG." + _rand(fakekeys.ALNUM, 22) + "." + tail


def _azure_conn_str() -> str:
    acct_key = base64.b64encode(secrets.token_bytes(64)).decode()
    return f"DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey={acct_key};EndpointSuffix=core.windows.net"


def _ssh_str(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _openssh_private_key(kind: str = "ed25519") -> str:
    """Build a synthetic unencrypted OpenSSH private key with the authentic openssh-key-v1 header (9 consecutive 'A's)."""
    # Magic + ciphername("none") + kdfname("none") + kdfoptions("") + nkeys(1)
    header = b"openssh-key-v1\x00" + _ssh_str(b"none") + _ssh_str(b"none") + _ssh_str(b"") + struct.pack(">I", 1)
    if kind == "ed25519":
        pub = _ssh_str(b"ssh-ed25519") + _ssh_str(secrets.token_bytes(32))
        priv = struct.pack(">II", 0x11223344, 0x11223344) + pub + _ssh_str(secrets.token_bytes(64)) + _ssh_str(b"test@local")
    else:  # rsa
        pub = _ssh_str(b"ssh-rsa") + _ssh_str(b"\x01\x00\x01") + _ssh_str(secrets.token_bytes(256))
        priv = struct.pack(">II", 0x55667788, 0x55667788) + pub + _ssh_str(secrets.token_bytes(512)) + _ssh_str(b"test@local")
    pad = (-len(priv)) % 8
    priv += bytes(range(1, pad + 1))
    blob = header + _ssh_str(pub) + _ssh_str(priv)
    b64 = base64.b64encode(blob).decode()
    assert "AAAAAAAAA" in b64, "unencrypted OpenSSH header must contain the real 9-'A' run"
    body = "\n".join(textwrap.wrap(b64, 70))
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----"


def _pem_key(label: str, nbytes: int = 384, headers: list[str] | None = None, crc: str = "") -> str:
    b64 = base64.b64encode(secrets.token_bytes(nbytes)).decode()
    lines = textwrap.wrap(b64, 64)
    if crc:
        lines.append(crc)
    prefix = ("\n".join(headers) + "\n\n") if headers else ""
    return f"-----BEGIN {label}-----\n{prefix}" + "\n".join(lines) + f"\n-----END {label}-----"


def _encrypted_pkcs1_key() -> str:
    iv_hex = secrets.token_hex(16).upper()
    return _pem_key("RSA PRIVATE KEY", 768, headers=["Proc-Type: 4,ENCRYPTED", f"DEK-Info: AES-128-CBC,{iv_hex}"])


def _pgp_private_key() -> str:
    return _pem_key(
        "PGP PRIVATE KEY BLOCK",
        512,
        headers=["Version: GnuPG v2", "Comment: Synthetic test key", "Hash: SHA256", "Charset: UTF-8", "MessageID: synth-1"],
        crc="=aB3d",
    )


def _csv_with_uuids(key_line: str) -> str:
    rng = random.Random(20261227)
    rows = [
        f"{i},{uuid.UUID(int=rng.getrandbits(128))},item_{i},active,{uuid.UUID(int=rng.getrandbits(128))}"
        for i in range(10)
    ]
    return "\n".join(rows) + "\n" + key_line + "\n"


F5_CONTEXTS = [
    ("json", lambda k: json.dumps({"path": "a/b", "k": k})),
    ("csv", lambda k: f"1,alice,{k},active"),
    ("bare", lambda k: k),
    ("path", lambda k: f"/etc/keys/{k}"),
    ("note_eq", lambda k: f"note={k}"),
    ("semicolon_note", lambda k: f"a/b;note={k}"),
    ("audio_note", lambda k: f"audio/pcm note={k}"),
    ("url_path", lambda k: f"https://api.example.com/hook/{k}/send"),
    ("csv_uuids", lambda k: _csv_with_uuids(f"SECRET_KEY={k}")),
]

EXACT_KEY_BUILDERS = [
    ("aws_akia", fakekeys.aws_key, "aws_access_key_id"),
    ("github_ghp", fakekeys.github_token, "github_token"),
    ("openai_sk_proj", _openai_proj_key, "openai_api_key"),
    ("openai_t3", _openai_t3_key, "openai_api_key"),
    ("anthropic", _anthropic_key, "anthropic_api_key"),
    ("gcp_aiza", _gcp_key, "gcp_api_key"),
    ("stripe_live", _stripe_live_key, "stripe_secret_key"),
]


def test_known_format_floor_enabled_and_rules_version_bumped():
    assert scan.KNOWN_FORMAT_FLOOR >= 0.5
    assert detect.RULES_VERSION not in ("2026-12-05.2", "2026-12-24.1")


@pytest.mark.parametrize("kname,kbuilder,expected_cls", EXACT_KEY_BUILDERS, ids=[x[0] for x in EXACT_KEY_BUILDERS])
@pytest.mark.parametrize("cname,cbuilder", F5_CONTEXTS, ids=[x[0] for x in F5_CONTEXTS])
def test_exact_formats_survive_hostile_zero_scorer(kname, kbuilder, expected_cls, cname, cbuilder):
    key = kbuilder()
    body = {"model": "x", "messages": [{"role": "user", "content": cbuilder(key)}]}
    sc = scan.Scanner(ZeroScorer(), threshold=0.5, salt=b"s" * 16)
    findings, _ = sc.scan(body)
    assert findings, f"{kname} in {cname} was missed under ZeroScorer"
    assert any(f.cls == expected_cls and f.score >= 0.5 for f in findings)


@pytest.mark.parametrize("mode", ["block", "redact", "ask", "observe"])
def test_exact_formats_all_modes_with_zero_scorer(conf, mode):
    """Across block, redact, ask, and observe, exact keys in hard F5 contexts are never overruled by a low model score."""
    async def go():
        cases = [
            ("json_ghp", json.dumps({"path": "a/b", "k": fakekeys.github_token()})),
            ("csv_akia", f"1,alice,{fakekeys.aws_key()},active"),
            ("bare_sk_proj", _openai_proj_key()),
            ("path_akia", f"/etc/keys/{fakekeys.aws_key()}"),
            ("note_ghp", f"a/b;note={fakekeys.github_token()}"),
            ("url_path_akia", f"https://api.example.com/hook/{fakekeys.aws_key()}/send"),
            ("csv_uuids_ghp", _csv_with_uuids(f"GITHUB_TOKEN={fakekeys.github_token()}")),
        ]
        for label, content in cases:
            # Extract the synthetic key token to verify zero secret leaks in logs/responses/cache
            cands = [c for c in detect.extract(content) if c.exact_format]
            assert cands, f"no exact_format candidate for {label}"
            body = {"model": "x", "messages": [{"role": "user", "content": content}]}
            raw = json.dumps(body).encode()
            async with Harness(mode, "--ask-timeout", "0.3") as h:
                h.guard.scanner.scorer = ZeroScorer()
                h.guard.model_ok = True
                if mode in ("block", "ask"):
                    r = await h.post(body)
                    assert r.status == 400, f"{mode}/{label}: expected 400, got {r.status}"
                    assert h.received == []
                elif mode == "redact":
                    r = await h.post(body)
                    assert r.status == 200, f"{mode}/{label}: expected 200, got {r.status}"
                    sent = h.received[0].decode()
                    assert "[REDACTED:" in sent
                else:
                    r = await h.post(data=raw, headers={"Content-Type": "application/json"})
                    assert r.status == 200 and h.received == [raw]
                    lines = await h.wait_log(lambda d: d.get("action") == "observed")
                    assert lines and lines[0]["findings"]
                # Verify secret span never appears in disk state
                sec_span = content[cands[0].start:cands[0].end]
                assert sec_span not in conf_text(conf)
    run(go())


def test_trailing_hyphen_vendor_keys_are_exact_format():
    for key in (
        _gcp_key(trailing_hyphen=True),
        _gitlab_key(trailing_hyphen=True),
        _telegram_key(trailing_hyphen=True),
        _sendgrid_key(trailing_hyphen=True),
    ):
        cands = detect.extract(f"value={key} done")
        assert any(c.exact_format for c in cands), "trailing hyphen key should match exact_format"


def test_b3_hyphen_capable_keys_followed_by_hyphen_and_old_suffix():
    """B3 regression: fixed-length hyphen-capable keys match when ending in '-', followed by '-'/'-old', or both,
    while rejecting longer contiguous alphanumeric strings."""
    builders = [
        ("gcp_api_key", _gcp_key),
        ("gitlab_token", _gitlab_key),
        ("telegram_bot_token", _telegram_key),
        ("sendgrid_key", _sendgrid_key),
    ]
    sc = scan.Scanner(ZeroScorer(), threshold=0.5, salt=b"s" * 16)
    for cls, builder in builders:
        for trailing in (False, True):
            key = builder(trailing_hyphen=trailing)
            for ctx in (f"/backup/{key}-old", f"{key}-", f"path/{key}-2026-12", f"val={key} ok"):
                cands = [c for c in detect.extract(ctx) if c.exact_format and c.cls == cls]
                assert cands, f"{cls} (trailing={trailing}) missed in {ctx!r}"
                assert f"prefix:{cls}" in cands[0].rules and key in ctx[cands[0].start:cands[0].end]
                findings, _ = sc.scan({"messages": [{"role": "user", "content": ctx}]})
                assert any(f.cls == cls and f.score >= 0.5 for f in findings)
        # An extra alphanumeric char immediately after a fixed-length key must NOT match that prefix rule
        longer = builder(trailing_hyphen=False) + "Z"
        cands = [c for c in detect.extract(f"id={longer} ok") if c.cls == cls]
        assert not cands, f"{cls} should not match when immediately followed by alphanumeric"


def test_b1_realistic_private_keys_escaped_pems_and_headers_are_floored():
    """B1: unencrypted OpenSSH ed25519/RSA, JSON-escaped PEMs across key types, passphrase PKCS#1, and PGP blocks."""
    raw_keys = [
        ("openssh_ed25519", _openssh_private_key("ed25519"), "ssh_private_key"),
        ("openssh_rsa", _openssh_private_key("rsa"), "ssh_private_key"),
        ("pkcs8", _pem_key("PRIVATE KEY", 512), "private_key_pem"),
        ("pkcs1_rsa", _pem_key("RSA PRIVATE KEY", 768), "private_key_pem"),
        ("ec", _pem_key("EC PRIVATE KEY", 256), "private_key_pem"),
        ("dsa", _pem_key("DSA PRIVATE KEY", 384), "private_key_pem"),
        ("encrypted_pkcs8", _pem_key("ENCRYPTED PRIVATE KEY", 512), "private_key_pem"),
        ("encrypted_pkcs1", _encrypted_pkcs1_key(), "private_key_pem"),
        ("pgp", _pgp_private_key(), "private_key_pem"),
    ]
    sc = scan.Scanner(ZeroScorer(), threshold=0.5, salt=b"s" * 16)
    for name, pem, expected_cls in raw_keys:
        variants = [
            ("raw", pem),
            ("json_escaped_n", pem.replace("\n", "\\n")),
            ("json_escaped_rn", pem.replace("\n", "\\r\\n")),
            ("json_escaped_t", pem.replace("\n", "\\t")),
            ("json_double_escaped", pem.replace("\n", "\\\\n")),
            ("csv_uuids", _csv_with_uuids(pem)),
        ]
        for vname, text in variants:
            cands = [c for c in detect.extract(text) if c.exact_format and c.cls == expected_cls]
            assert cands, f"B1 failed: {name}/{vname} not exact_format"
            findings, _ = sc.scan({"messages": [{"role": "user", "content": text}]})
            assert any(f.cls == expected_cls and f.score >= 0.5 for f in findings), f"B1 missed under ZeroScorer: {name}/{vname}"

    # Unified-diff prefixed passphrase-protected PKCS#1 header lines
    diff_pkcs1 = "\n".join("+" + line for line in _encrypted_pkcs1_key().splitlines())
    assert any(c.exact_format and c.cls == "private_key_pem" for c in detect.extract(diff_pkcs1))


def test_b1_placeholder_pems_remain_unfloored():
    """B1 placeholder guard: 16+ repeated chars, low entropy, prose, and placeholder words stay unfloored."""
    rand_b64 = base64.b64encode(secrets.token_bytes(192)).decode()
    fake_pems = [
        ("repeat_16_A", f"-----BEGIN OPENSSH PRIVATE KEY-----\n{'A' * 16}{rand_b64}\n-----END OPENSSH PRIVATE KEY-----"),
        ("repeat_64_X", "-----BEGIN RSA PRIVATE KEY-----\n" + "X" * 64 + "\n-----END RSA PRIVATE KEY-----"),
        ("low_entropy", "-----BEGIN PRIVATE KEY-----\n" + "ABAB" * 40 + "\n-----END PRIVATE KEY-----"),
        ("placeholder_word", f"-----BEGIN PRIVATE KEY-----\n{rand_b64[:40]}PLACEHOLDER{rand_b64[40:]}\n-----END PRIVATE KEY-----"),
        ("escaped_prose", "-----BEGIN RSA PRIVATE KEY-----\\n...insert your private key here...\\n-----END RSA PRIVATE KEY-----"),
    ]
    for name, text in fake_pems:
        cands = detect.extract(text)
        assert not any(c.exact_format for c in cands), f"{name} should NOT be exact_format"


def test_b2_bare_keys_after_escaped_breaks_and_url_escapes():
    """B2: bare keys right after \\n/\\r/\\t (incl. OpenAI tool-call JSON strings) or %XX URL escapes are floored."""
    key_specs = [
        ("github_token", fakekeys.github_token),
        ("aws_access_key_id", fakekeys.aws_key),
        ("openai_api_key", _openai_proj_key),
        ("gcp_api_key", _gcp_key),
        ("gitlab_token", _gitlab_key),
        ("telegram_bot_token", _telegram_key),
        ("sendgrid_key", _sendgrid_key),
    ]
    sc = scan.Scanner(ZeroScorer(), threshold=0.5, salt=b"s" * 16)
    for cls, builder in key_specs:
        k = builder()
        # OpenAI tool-call arguments are a JSON-encoded string whose content has literal \n escapes
        tool_args = json.dumps({"content": f"header\n{k}\nfooter"})
        cases = [
            ("esc_n", f"line1\\n{k}\\nline3"),
            ("esc_r", f"line1\\r{k}\\rline3"),
            ("esc_t", f"col1\\t{k}\\tcol3"),
            ("url_3D", f"https://example.com/q?v%3D{k}%26ok=1"),
            ("url_20", f"https://example.com/q?v%20{k}%20ok"),
            ("url_0a", f"body%0a{k}%0aend"),
            ("tool_args", tool_args),
        ]
        for cname, text in cases:
            cands = [c for c in detect.extract(text) if c.exact_format and c.cls == cls]
            assert cands, f"B2 missed {cls} in {cname}"
            findings, _ = sc.scan({"messages": [{"role": "user", "content": text}]})
            assert any(f.cls == cls and f.score >= 0.5 for f in findings), f"B2 scanner missed {cls} in {cname}"

        # Boundary still rejects keys glued to ordinary word chars
        glued = f"prefix{k}"
        assert not any(c.exact_format and c.cls == cls for c in detect.extract(glued)), f"{cls} matched glued word prefix"

    # Azure connection string in JSON-escaped string stops cleanly before \n
    az = _azure_conn_str()
    az_esc = f"conn\\n{az}\\nnext=1"
    az_cands = [c for c in detect.extract(az_esc) if c.exact_format and c.cls == "azure_connection_string"]
    assert az_cands and az_esc[az_cands[0].start:az_cands[0].end] == az


@pytest.mark.parametrize("mode", ["block", "redact", "ask", "observe"])
@pytest.mark.parametrize("stream", [False, True])
def test_b1_b2_b3_end_to_end_proxy_and_streaming(conf, mode, stream):
    """End-to-end proxy check (incl. stream: true) for OpenSSH + JSON-escaped PEM after CSV+UUIDs,
    \\n-prefixed keys in OpenAI tool-call arguments, and B3 -old paths."""
    async def go():
        ssh_ed = _openssh_private_key("ed25519")
        pkcs8_esc = _pem_key("PRIVATE KEY", 384).replace("\n", "\\n")
        gh_key = fakekeys.github_token()
        gl_key = _gitlab_key()

        bodies = [
            ("openssh_csv_uuids", ssh_ed, {
                "model": "x", "stream": stream,
                "messages": [{"role": "user", "content": _csv_with_uuids(ssh_ed)}],
            }),
            ("json_esc_pem_csv_uuids", pkcs8_esc, {
                "model": "x", "stream": stream,
                "messages": [{"role": "user", "content": _csv_with_uuids(pkcs8_esc)}],
            }),
            ("tool_call_esc_n", gh_key, {
                "model": "x", "stream": stream,
                "messages": [{
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "write_file", "arguments": json.dumps({"content": f"row1\n{gh_key}\nrow2"})},
                    }],
                }],
            }),
            ("b3_backup_old", gl_key, {
                "model": "x", "stream": stream,
                "messages": [{"role": "user", "content": f"/backup/{gl_key}-old"}],
            }),
        ]
        for label, needle, body in bodies:
            raw = json.dumps(body).encode()
            async with Harness(mode, "--ask-timeout", "0.3") as h:
                h.guard.scanner.scorer = ZeroScorer()
                h.guard.model_ok = True
                if mode in ("block", "ask"):
                    r = await h.post(body)
                    assert r.status == 400, f"{mode}/stream={stream}/{label}: expected 400, got {r.status}"
                    assert h.received == []
                elif mode == "redact":
                    r = await h.post(body)
                    assert r.status == 200, f"{mode}/stream={stream}/{label}: expected 200, got {r.status}"
                    sent = h.received[0].decode()
                    assert "[REDACTED:" in sent
                    assert needle not in sent
                else:
                    r = await h.post(data=raw, headers={"Content-Type": "application/json"})
                    assert r.status == 200 and h.received == [raw]
                    lines = await h.wait_log(lambda d: d.get("action") == "observed")
                    assert lines and lines[0]["findings"]
                assert needle not in conf_text(conf)
    run(go())


def test_high_threshold_still_catches_exact_formats():
    key = fakekeys.github_token()
    sc = scan.Scanner(ZeroScorer(), threshold=0.99, salt=b"s" * 16)
    findings, _ = sc.scan({"messages": [{"role": "user", "content": key}]})
    assert findings and findings[0].cls == "github_token"


def test_allowlist_still_overrides_exact_format_floor(conf):
    key = fakekeys.aws_key()
    body = {"model": "x", "messages": [{"role": "user", "content": f"bare {key}"}]}

    async def go():
        async with Harness("block") as h:
            h.guard.scanner.scorer = ZeroScorer()
            r1 = await h.post(body)
            assert r1.status == 400
            fp = h.log_lines()[-1]["findings"][0]["fp"]
            h.guard.scanner.allow.add(fp)
            r2 = await h.post(body)
            assert r2.status == 200 and len(h.received) == 1
    run(go())


def test_generic_jwt_bip39_and_placeholders_are_not_floored():
    """Generic high-entropy strings, JWTs, BIP39 prose, official doc samples, and placeholders stay model-scored."""
    generic = _rand(fakekeys.ALNUM, 40)
    # Build doc examples dynamically so no key-shaped literal sits in test source
    aws_doc = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    asia_doc = "ASIA" + "IOSFODNN7" + "EXAMPLE"
    stripe_doc = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
    github_gho_doc = "gho_" + "16C7e42F292c" + "6912E7710c83" + "8347Ae178B4a"
    azurite_key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6" + "IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
    azurite_doc = (
        f"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={azurite_key};"
        "BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"
    )
    benign_samples = [
        ("generic_bare", generic),
        ("generic_json", json.dumps({"id": generic})),
        ("aws_official_doc", f"AWS_ACCESS_KEY_ID={aws_doc}"),
        ("asia_official_doc", f"AWS_ACCESS_KEY_ID={asia_doc}"),
        ("stripe_official_doc", f"STRIPE_KEY={stripe_doc}"),
        ("github_gho_official_doc", f"Authorization: Bearer {github_gho_doc}"),
        ("azurite_official_doc", f"AZURE_STORAGE_CONNECTION_STRING={azurite_doc}"),
        ("aws_repeated_x", "AKIA" + "X" * 16),
        ("aws_word_dummy", "AKIA" + "DUMMYKEYABCDEFGH"),
        ("asia_allcaps_word", "Region: " + "ASIA" + "PACIFICREGIONONE"),
        ("ghp_repeated_x", "ghp_" + "x" * 36),
        ("ghp_sequential", "ghp_" + "1234567890abcdef" * 2 + "1234"),
        ("ghp_placeholder_word", "ghp_" + "exampletokenexampletokenexample12345"[:36]),
        ("sk_proj_repeated_x", "sk-proj-" + "x" * 48),
        ("sk_proj_slug", "sk-proj-my-cool-project-name-for-local-dev-mode"),
        ("sk_proj_test_seq", "sk-proj-test1234567890abcdef1234567890abcdef1234567890"),
        ("sk_ant_repeated_x", "sk-ant-api03-" + "x" * 90),
        ("aiza_placeholder", "AIzaSyDummyExampleKey" + "0" * 18),
        ("slack_zeroed", "xoxb-000000000000-000000000000-" + _rand(fakekeys.ALNUM, 24)),
        ("pem_dummy", "-----BEGIN RSA PRIVATE KEY-----\n" + "X" * 64 + "\n-----END RSA PRIVATE KEY-----"),
        ("pem_prose", "-----BEGIN RSA PRIVATE KEY-----\n...insert your private key here...\n-----END RSA PRIVATE KEY-----"),
        ("jwt_sample", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
        ("bip39_words", "about above absent absorb abstract absurd abuse access accident account accuse achieve"),
        ("git_sha", "commit " + hashlib.sha1(b"commit1").hexdigest()),
        ("uuid_csv", f"1,{uuid.uuid4()},active"),
    ]
    sc = scan.Scanner(ZeroScorer(), threshold=0.5, salt=b"s" * 16)
    for label, text in benign_samples:
        cands = detect.extract(text)
        assert not any(c.exact_format for c in cands), f"{label} should NOT have exact_format=True"
        findings, _ = sc.scan({"messages": [{"role": "user", "content": text}]})
        assert findings == [], f"{label} should stay model-scored (not floored)"


@pytest.mark.parametrize("mode", ["block", "redact", "ask", "observe"])
def test_rules_version_bump_invalidates_v031_cache(conf, mode):
    """A v0.3.1 cache (r2026-12-24.1) that cached 'hits: []' for a missed F5 key must be ignored in 0.3.2."""
    os.makedirs(conf, mode=0o700, exist_ok=True)
    salt = b"\x22" * 16
    with open(conf / "salt", "wb") as f:
        f.write(salt)
    key = fakekeys.github_token()
    seg = json.dumps({"path": "a/b", "k": key})
    body = {"model": "x", "messages": [{"role": "user", "content": seg}]}
    seg_h = hmac.new(salt, seg.encode(), hashlib.sha256).hexdigest()
    old_cache = conf / "scan-cache-v3-r2026-12-24.1-patterns-t0.5.jsonl"
    old_cache.write_text(json.dumps({"h": seg_h, "hits": []}) + "\n", encoding="utf-8")

    async def go():
        async with Harness(mode, "--ask-timeout", "0.3") as h:
            h.guard.scanner.scorer = ZeroScorer()
            assert os.path.basename(h.guard.scanner.cache_path) != old_cache.name
            if mode in ("block", "ask"):
                r = await h.post(body)
                assert r.status == 400 and h.received == []
            elif mode == "redact":
                r = await h.post(body)
                assert r.status == 200 and "[REDACTED:github_token:" in h.received[0].decode()
                assert key not in h.received[0].decode()
            else:
                raw = json.dumps(body).encode()
                r = await h.post(data=raw, headers={"Content-Type": "application/json"})
                assert r.status == 200 and h.received == [raw]
                lines = await h.wait_log(lambda d: d.get("action") == "observed")
                assert lines[0]["findings"][0]["class"] == "github_token"
            assert key not in conf_text(conf)
    run(go())


@pytest.mark.skipif(not os.environ.get("LLM_GUARD_TEST_MODEL"), reason="set LLM_GUARD_TEST_MODEL to a model directory")
def test_f5_end_to_end_with_real_onnx_model(conf):
    """Real ONNX model end-to-end: F5 exact formats caught across all modes; placeholders & benign artifacts pass."""
    model = os.environ["LLM_GUARD_TEST_MODEL"]

    async def go():
        # 1. block mode: hard F5 contexts blocked, placeholders & benign artifacts forwarded
        async with Harness("block", "--model", model) as h:
            assert h.guard.model_ok
            f5_bodies = [
                {"model": "x", "messages": [{"role": "user", "content": json.dumps({"path": "a/b", "k": fakekeys.github_token()})}]},
                {"model": "x", "messages": [{"role": "user", "content": f"1,alice,{fakekeys.aws_key()},active"}]},
                {"model": "x", "messages": [{"role": "user", "content": _openai_proj_key()}]},
                {"model": "x", "messages": [{"role": "user", "content": f"/etc/keys/{fakekeys.aws_key()}"}]},
                {"model": "x", "messages": [{"role": "user", "content": f"audio/pcm note={fakekeys.github_token()}"}]},
                {"model": "x", "messages": [{"role": "user", "content": f"https://api.example.com/hook/{fakekeys.aws_key()}/send"}]},
                {"model": "x", "messages": [{"role": "user", "content": _csv_with_uuids(f"AWS_ACCESS_KEY_ID={fakekeys.aws_key()}")}]},
                {"model": "x", "messages": [{"role": "user", "content": _csv_with_uuids(f"GITHUB_TOKEN={fakekeys.github_token()}")}]},
                {"model": "x", "stream": True, "messages": [{"role": "user", "content": _csv_with_uuids(_openssh_private_key("ed25519"))}]},
                {"model": "x", "messages": [{"role": "user", "content": _csv_with_uuids(_openssh_private_key("rsa"))}]},
                {"model": "x", "messages": [{"role": "user", "content": _csv_with_uuids(_pem_key("PRIVATE KEY", 384).replace("\n", "\\n"))}]},
                {"model": "x", "messages": [{"role": "user", "content": _csv_with_uuids(_encrypted_pkcs1_key())}]},
                {"model": "x", "messages": [{"role": "user", "content": _csv_with_uuids(_pgp_private_key())}]},
                {"model": "x", "messages": [{
                    "role": "assistant", "content": None,
                    "tool_calls": [{"id": "c1", "type": "function", "function": {
                        "name": "write", "arguments": json.dumps({"content": f"a\n{fakekeys.github_token()}\nb"})
                    }}],
                }]},
                {"model": "x", "messages": [{"role": "user", "content": f"/backup/{_gitlab_key()}-old"}]},
                {"model": "x", "messages": [{"role": "user", "content": f"/backup/{_gcp_key()}-old"}]},
                {"model": "x", "messages": [{"role": "user", "content": f"/backup/{_telegram_key()}-old"}]},
                {"model": "x", "messages": [{"role": "user", "content": f"/backup/{_sendgrid_key()}-old"}]},
            ]
            for i, b in enumerate(f5_bodies):
                r = await h.post(b)
                assert r.status == 400, f"real model missed F5 case {i}: {r.text}"
            assert h.received == []

            aws_doc = "AKIA" + "IOSFODNN7" + "EXAMPLE"
            stripe_doc = "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
            clean_bodies = [
                {"model": "x", "messages": [{"role": "user", "content": f"export AWS_ACCESS_KEY_ID={aws_doc}\n"}]},
                {"model": "x", "messages": [{"role": "user", "content": f"Stripe sample: {stripe_doc}\n"}]},
                {"model": "x", "messages": [{"role": "user", "content": "GITHUB_TOKEN=ghp_" + "x" * 36}]},
                {"model": "x", "messages": [{"role": "user", "content": "OPENAI_API_KEY=sk-proj-" + "x" * 48}]},
                {"model": "x", "messages": [{"role": "user", "content": "Region code: " + "ASIA" + "PACIFICREGIONONE"}]},
                {"model": "x", "messages": [{"role": "user", "content": f"1,{uuid.uuid4()},active\n2,{uuid.uuid4()},ok"}]},
            ]
            for i, b in enumerate(clean_bodies):
                r = await h.post(b)
                assert r.status == 200, f"real model false alarm on clean case {i}: {r.text}"
            assert len(h.received) == len(clean_bodies)

        # 2. redact mode: CSV-with-UUIDs key redacted cleanly
        k = fakekeys.github_token()
        async with Harness("redact", "--model", model) as h:
            r = await h.post({"model": "x", "messages": [{"role": "user", "content": _csv_with_uuids(f"GITHUB_TOKEN={k}")}]})
            assert r.status == 200 and "[REDACTED:github_token:" in h.received[0].decode()
            assert k not in h.received[0].decode() and k not in conf_text(conf)

        # 3. ask mode (timeout -> block)
        k2 = _openai_proj_key()
        async with Harness("ask", "--model", model, "--ask-timeout", "0.3") as h:
            r = await h.post({"model": "x", "messages": [{"role": "user", "content": json.dumps({"path": "a/b", "k": k2})}]})
            assert r.status == 400 and h.received == [] and k2 not in conf_text(conf)

        # 4. observe mode: forwards unchanged and logs finding
        k3 = fakekeys.aws_key()
        raw = json.dumps({"model": "x", "messages": [{"role": "user", "content": f"https://api.example.com/hook/{k3}/send"}]}).encode()
        async with Harness("observe", "--model", model) as h:
            r = await h.post(data=raw, headers={"Content-Type": "application/json"})
            assert r.status == 200 and h.received == [raw]
            lines = await h.wait_log(lambda d: d.get("action") == "observed")
            assert lines[0]["findings"][0]["class"] == "aws_access_key_id"
            assert k3 not in conf_text(conf)
    run(go())


def test_pem_escaped_ws_linear_on_long_backslash_runs():
    import time
    from llm_secret_guard import detect

    assert detect.PEM_ESCAPED_WS_RE.sub("\n", r"a\nb\\rc\\\td\\X") == "a\nb\nc\nd\\\\X"
    crafted = "-----BEGIN PRIVATE KEY-----\n" + ("\\" * 40000) + "X\n-----END PRIVATE KEY-----"
    t0 = time.monotonic()
    detect.extract(crafted)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"quadratic PEM backslash scan regression: {elapsed:.3f}s"
