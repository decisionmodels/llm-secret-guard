"""fetch-model, allow list and log command."""
import functools
import hashlib
import http.server
import json
import os
import stat
import threading

import pytest

from llm_secret_guard import cli, model, proxy


def make_model_dir(path):
    path.mkdir(parents=True, exist_ok=True)
    files = {}
    for name in model.MODEL_FILES:
        data = os.urandom(3000) + name.encode()
        (path / name).write_bytes(data)
        files[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    return {"version": "test", "base_url": None, "files": files}


def mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


def test_fetch_from_dir_installs_verified_files(tmp_path):
    manifest = make_model_dir(tmp_path / "src")
    dest = tmp_path / "conf" / "model"
    done = model.fetch_model(str(dest), manifest, from_dir=str(tmp_path / "src"), log=lambda m: None)
    assert sorted(done) == sorted(model.MODEL_FILES)
    for name, spec in manifest["files"].items():
        assert hashlib.sha256((dest / name).read_bytes()).hexdigest() == spec["sha256"]
    assert mode(dest) == 0o700
    assert not [n for n in os.listdir(dest) if n.endswith(".part")]
    # a second run recognises the verified files and leaves them alone
    msgs = []
    model.fetch_model(str(dest), manifest, from_dir=str(tmp_path / "src"), log=msgs.append)
    assert all("already installed" in m for m in msgs)


def test_hash_mismatch_is_rejected_and_nothing_is_installed(tmp_path):
    manifest = make_model_dir(tmp_path / "src")
    tampered = tmp_path / "src" / "tokenizer.json"
    data = bytearray(tampered.read_bytes())
    data[10] ^= 0xFF
    tampered.write_bytes(bytes(data))
    dest = tmp_path / "conf" / "model"
    with pytest.raises(model.FetchError, match="SHA-256"):
        model.fetch_model(str(dest), manifest, from_dir=str(tmp_path / "src"), log=lambda m: None)
    assert os.listdir(dest) == []  # not even the files that were fine


def test_size_mismatch_and_oversize_are_rejected(tmp_path):
    manifest = make_model_dir(tmp_path / "src")
    manifest["files"]["guard.json"]["bytes"] += 1
    with pytest.raises(model.FetchError, match="size"):
        model.fetch_model(str(tmp_path / "d1"), manifest, from_dir=str(tmp_path / "src"), log=lambda m: None)
    manifest["files"]["guard.json"]["bytes"] -= 2
    with pytest.raises(model.FetchError, match="larger"):
        model.fetch_model(str(tmp_path / "d2"), manifest, from_dir=str(tmp_path / "src"), log=lambda m: None)


def test_failed_replace_keeps_the_existing_install(tmp_path):
    manifest = make_model_dir(tmp_path / "good")
    dest = str(tmp_path / "conf" / "model")
    model.fetch_model(dest, manifest, from_dir=str(tmp_path / "good"), log=lambda m: None)
    bad = tmp_path / "bad"
    bad_manifest = make_model_dir(bad)
    (bad / "model.onnx").write_bytes(b"corrupt")
    with pytest.raises(model.FetchError):
        model.fetch_model(dest, bad_manifest, from_dir=str(bad), force=True, log=lambda m: None)
    assert hashlib.sha256(open(os.path.join(dest, "model.onnx"), "rb").read()).hexdigest() == manifest["files"]["model.onnx"]["sha256"]
    with pytest.raises(model.FetchError, match="--force"):
        model.fetch_model(dest, bad_manifest, from_dir=str(bad), log=lambda m: None)


def serve(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    handler.log_message = lambda *a, **k: None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_download_over_http_loopback_and_tampered_download(tmp_path):
    manifest = make_model_dir(tmp_path / "web")
    srv = serve(tmp_path / "web")
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        dest = str(tmp_path / "conf" / "model")
        model.fetch_model(dest, manifest, url=url, log=lambda m: None)
        assert (tmp_path / "conf" / "model" / "prefilter.npz").exists()
        (tmp_path / "web" / "guard.json").write_bytes(b"{}" + b" " * (manifest["files"]["guard.json"]["bytes"] - 2))
        with pytest.raises(model.FetchError, match="SHA-256"):
            model.fetch_model(str(tmp_path / "conf2" / "model"), manifest, url=url, log=lambda m: None)
        assert os.listdir(tmp_path / "conf2" / "model") == []
    finally:
        srv.shutdown()


def test_url_scheme_is_restricted(tmp_path):
    manifest = make_model_dir(tmp_path / "src")
    for url in ("http://example.com/m", "file:///etc", "ftp://x/y"):
        with pytest.raises(model.FetchError, match="https"):
            model.fetch_model(str(tmp_path / "d"), manifest, url=url, log=lambda m: None)


def run_cli(monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["llm-secret-guard", *argv])
    cli.main()


def test_cli_without_location_explains(conf, tmp_path, monkeypatch):
    manifest = make_model_dir(tmp_path / "src")
    mf = tmp_path / "m.json"
    mf.write_text(json.dumps(manifest))
    with pytest.raises(SystemExit) as e:
        run_cli(monkeypatch, "fetch-model", "--manifest", str(mf))
    assert "no download location is configured in this build; use --from DIR or --url" in str(e.value)
    run_cli(monkeypatch, "fetch-model", "--manifest", str(mf), "--from", str(tmp_path / "src"))
    assert (conf / "model" / "model.onnx").exists() and mode(conf / "model") == 0o700


def test_shipped_manifest_is_well_formed(conf, monkeypatch):
    m = model.load_manifest()
    assert isinstance(m["version"], str) and m["version"]
    for name in model.MODEL_FILES:  # the release manifest pins every model file by hash and size
        f = m["files"][name]
        assert len(f["sha256"]) == 64 and int(f["sha256"], 16) >= 0 and isinstance(f["bytes"], int) and f["bytes"] > 0
    if m["base_url"] is None:  # download location not set yet (set at publication): refuse cleanly
        with pytest.raises(SystemExit) as e:
            run_cli(monkeypatch, "fetch-model")
        assert "no download location is configured" in str(e.value)
    else:  # release builds pin the model download to one Hugging Face commit
        prefix = "https://huggingface.co/decisionmodels/llm-secret-guard/resolve/"
        assert m["base_url"].startswith(prefix)
        rev = m["base_url"][len(prefix):]
        assert len(rev) == 40 and int(rev, 16) >= 0


def test_allow_validates_fingerprint_and_flattens_note(conf, monkeypatch):
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, "allow", "not-a-fingerprint")
    run_cli(monkeypatch, "allow", "0123456789ab", "line one\nabcdef012345 fake allow", "\r\tend")
    lines = open(conf / "allow.txt").read().splitlines()
    assert len(lines) == 1 and lines[0].startswith("0123456789ab ")
    assert proxy.load_allow() == {"0123456789ab"}
    assert mode(conf / "allow.txt") == 0o600


def test_load_allow_ignores_malformed_entries(conf):
    os.makedirs(conf, mode=0o700)
    (conf / "allow.txt").write_text("# c\n0123456789ab ok\nZZZ bad\nabcdef012345\n")
    assert proxy.load_allow() == {"0123456789ab", "abcdef012345"}


def test_log_command_skips_unparsable_lines(conf, monkeypatch, capsys):
    os.makedirs(conf, mode=0o700)
    good = {"ts": "2026-12-05T00:00:00Z", "action": "blocked", "upstream": "mock", "path": "/x", "guard_ms": 1,
            "findings": [{"class": "aws_access_key_id", "location": "a@1"}]}
    (conf / "guard.log.jsonl").write_text('{"ts": "trunc\n' + json.dumps(good) + "\n[1, 2]\n{}\n")
    run_cli(monkeypatch, "log")
    out = capsys.readouterr().out
    assert "blocked" in out and "aws_access_key_id@a@1" in out


def test_no_model_warning_is_plain():
    w = proxy.NO_MODEL_WARNING
    assert "pattern-only" in w and "NOT suitable for block mode" in w and "fetch-model" in w and "observe" in w
