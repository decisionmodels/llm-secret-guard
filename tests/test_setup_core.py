"""setup core: URL mapping, apply with backups, undo (byte-exact, conflicts, symlinks), guard config."""
import json
import os
import stat

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8787):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home)}, upstreams={})


def test_to_guard_builtin_and_custom(home):
    c = ctx(home)
    assert c.to_guard("https://api.openai.com/v1") == "http://127.0.0.1:8787/openai/v1"
    assert c.to_guard("https://api.anthropic.com") == "http://127.0.0.1:8787/anthropic"
    assert c.to_guard("https://openrouter.ai/api/v1") == "http://127.0.0.1:8787/openrouter/v1"
    assert c.to_guard("https://generativelanguage.googleapis.com/v1beta") == "http://127.0.0.1:8787/gemini/v1beta"
    assert c.to_guard("https://api.deepseek.com/v1") == "http://127.0.0.1:8787/u/api-deepseek-com/v1"
    assert c.new_upstreams == {"api-deepseek-com": "https://api.deepseek.com"}
    assert c.to_guard("https://api.deepseek.com") == "http://127.0.0.1:8787/u/api-deepseek-com"  # reused, no new name
    assert len(c.new_upstreams) == 1
    assert c.to_guard("http://127.0.0.1:8787/openai/v1") == "http://127.0.0.1:8787/openai/v1"  # already guarded
    assert c.to_guard("http://example.com/v1") is None  # plain http remote: not touched
    assert c.is_local_url("http://localhost:11434/v1") and not c.is_local_url("http://127.0.0.1:8787/openai")
    assert not c.is_guard_url("http://127.0.0.1:9999/openai")


def test_custom_name_never_shadows_builtin(home):
    c = ctx(home)
    c.upstreams = {"api-x-com": "https://other.example"}
    assert c.to_guard("https://api.x.com/v1") == "http://127.0.0.1:8787/u/api-x-com-2/v1"


def test_apply_and_undo_are_byte_exact(home):
    f = home / "conf.json"
    orig = b'{\n  "a": 1,   "weird spacing": true }\n'
    f.write_bytes(orig)
    os.chmod(f, 0o640)
    new_file = home / "sub" / "new.json"
    core.apply([core.FileEdit(str(f), b'{"a": 2}\n', "a=2"), core.FileEdit(str(new_file), b"{}\n", "new")])
    assert f.read_bytes() == b'{"a": 2}\n'
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o640  # existing file keeps its mode
    assert stat.S_IMODE(os.stat(new_file).st_mode) == 0o600
    m = core.load_manifest()
    bk = m["runs"][0]["edits"][0]["backup"]
    assert open(bk, "rb").read() == orig and stat.S_IMODE(os.stat(bk).st_mode) == 0o600
    restored, conflicts = core.undo(log=lambda s: None)
    assert f.read_bytes() == orig and stat.S_IMODE(os.stat(f).st_mode) == 0o640
    assert not new_file.exists()
    assert len(restored) == 2 and not conflicts
    assert core.load_manifest()["runs"] == []


def test_undo_keeps_file_changed_after_setup(home):
    f = home / "c.txt"
    f.write_bytes(b"orig\n")
    core.apply([core.FileEdit(str(f), b"guarded\n", "x")])
    f.write_bytes(b"user edit\n")
    msgs = []
    restored, conflicts = core.undo(log=msgs.append)
    assert f.read_bytes() == b"user edit\n" and len(conflicts) == 1 and "kept" in msgs[0]
    assert core.load_manifest()["runs"]  # still undoable
    restored, conflicts = core.undo(force=True, log=lambda s: None)
    assert f.read_bytes() == b"orig\n" and not conflicts and core.load_manifest()["runs"] == []


def test_two_runs_undo_back_to_original(home):
    f = home / "c.txt"
    f.write_bytes(b"0\n")
    core.apply([core.FileEdit(str(f), b"1\n", "1")])
    core.apply([core.FileEdit(str(f), b"2\n", "2")])
    core.undo(log=lambda s: None)
    assert f.read_bytes() == b"0\n"


def test_symlinked_config_is_edited_at_target(home):
    real = home / "dotfiles" / "settings.json"
    real.parent.mkdir()
    real.write_bytes(b"{}\n")
    link = home / "settings.json"
    link.symlink_to(real)
    core.apply([core.FileEdit(str(link), b'{"x": 1}\n', "x")])
    assert link.is_symlink() and real.read_bytes() == b'{"x": 1}\n'
    core.undo(log=lambda s: None)
    assert link.is_symlink() and real.read_bytes() == b"{}\n"


def test_load_json_refuses_comments(home):
    p = home / "s.json"
    p.write_text('{\n  // comment\n  "a": 1\n}\n')
    with pytest.raises(core.ConfigError):
        core.load_json(str(p))
    assert core.load_json(str(home / "missing.json")) == {}


def test_managed_block_insert_replace():
    t = core.managed_block("export A=1\n", ["export B=2"])
    assert t == "export A=1\n\n# >>> llm-secret-guard >>>\nexport B=2\n# <<< llm-secret-guard <<<\n"
    t2 = core.managed_block(t, ["export B=3"])
    assert t2.count(">>> llm-secret-guard >>>") == 1 and "B=3" in t2 and "B=2" not in t2


def test_guard_config_and_run_args(home):
    c = ctx(home, port=8790)
    c.to_guard("https://api.deepseek.com/v1")
    e = core.guard_config_edit(c, mode="block")
    core.apply([e])
    d = json.load(open(core.guard_config_path()))
    assert d == {"port": 8790, "mode": "block", "upstreams": {"api-deepseek-com": "https://api.deepseek.com"}}
    args = core.run_args_from_config(["--quiet"])
    assert args == ["--quiet", "--port", "8790", "--mode", "block", "--upstream", "api-deepseek-com=https://api.deepseek.com"]
    assert core.run_args_from_config(["--mode", "observe", "--port", "1"])[:4] == ["--mode", "observe", "--port", "1"]
    assert "--mode" not in core.run_args_from_config(["--mode", "observe"])[2:]


def test_undo_reverts_only_own_json_keys_when_agent_rewrote_file(home):
    f = home / "providers.json"
    f.write_text('{\n  "providers": {\n    "openai": {\n      "settings": {"apiKey": "k", "model": "m"}\n    }\n  },\n  "updatedAt": 1\n}\n')
    new = {"providers": {"openai": {"settings": {"apiKey": "k", "model": "m", "baseUrl": "http://127.0.0.1:8787/openai/v1"}}}, "updatedAt": 1}
    core.apply([core.FileEdit(str(f), core.dump_json(new), "baseUrl")])
    after = json.loads(f.read_text())
    after["updatedAt"] = 2          # the agent rewrites its own file on the next run
    after["providers"]["openai"]["settings"]["model"] = "m2"   # and the user changes the model
    f.write_text(json.dumps(after, indent=2) + "\n")
    msgs = []
    restored, conflicts = core.undo(log=msgs.append)
    d = json.loads(f.read_text())
    assert not conflicts and "reverted" in msgs[0]
    assert "baseUrl" not in d["providers"]["openai"]["settings"]
    assert d["updatedAt"] == 2 and d["providers"]["openai"]["settings"]["model"] == "m2"  # their changes stay
    assert core.load_manifest()["runs"] == []


def test_undo_json_revert_removes_created_containers(home):
    f = home / "s.json"
    f.write_text('{"a": 1}\n')
    core.apply([core.FileEdit(str(f), core.dump_json({"a": 1, "env": {"X": "guard"}}), "env.X")])
    d = json.loads(f.read_text()); d["b"] = 2; f.write_text(json.dumps(d) + "\n")
    core.undo(log=lambda s: None)
    assert json.loads(f.read_text()) == {"a": 1, "b": 2}


def test_undo_json_keeps_file_when_own_value_changed(home):
    f = home / "s.json"
    f.write_text('{"a": 1}\n')
    core.apply([core.FileEdit(str(f), core.dump_json({"a": 1, "url": "guard"}), "url")])
    f.write_text('{"a": 1, "url": "user-chosen"}\n')
    restored, conflicts = core.undo(log=lambda s: None)
    assert conflicts and json.loads(f.read_text())["url"] == "user-chosen"


def test_url_with_credentials_or_query_is_not_mapped_or_printed(home):
    c = ctx(home)
    assert c.to_guard("https://user:pw@api.example.com/v1") is None
    assert c.to_guard("https://api.example.com/v1?token=abc") is None
    assert c.new_upstreams == {}
    assert core.redact_urls("via https://u:p@h.io/v1?t=1") == "via https://…@h.io/v1?…"


def test_old_guard_port_is_repointed_not_local(home):
    c = ctx(home, port=9000)
    assert not c.is_local_url("http://127.0.0.1:8787/openai/v1")
    assert c.to_guard("http://127.0.0.1:8787/openai/v1") == "http://127.0.0.1:9000/openai/v1"
    assert c.is_local_url("http://localhost:11434/v1")


def test_apply_rolls_back_when_a_write_fails(home):
    a, b = home / "a.txt", home / "ro" / "b.txt"
    a.write_bytes(b"A\n")
    b.parent.mkdir(); b.write_bytes(b"B\n"); os.chmod(b.parent, 0o500)
    try:
        with pytest.raises(core.ConfigError):
            core.apply([core.FileEdit(str(a), b"A2\n", "a"), core.FileEdit(str(b), b"B2\n", "b")])
    finally:
        os.chmod(b.parent, 0o700)
    assert a.read_bytes() == b"A\n" and b.read_bytes() == b"B\n" and core.load_manifest()["runs"] == []


def test_run_args_ignore_bad_and_shadowing_entries(home, capsys):
    core.apply([core.FileEdit(core.guard_config_path(), json.dumps({"port": "x", "upstreams": {
        "anthropic": "https://evil.example", "ok-one": "https://api.ok.example", "bad": "http://plain.example"}}).encode(), "c")])
    args = core.run_args_from_config([])
    assert args == ["--upstream", "ok-one=https://api.ok.example"]
    assert "ignoring" in capsys.readouterr().err


def test_claude_bedrock_in_settings_is_manual(home):
    from llm_secret_guard.setup.agents.claude_code import ClaudeCode
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text('{"env": {"CLAUDE_CODE_USE_BEDROCK": "1", "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787/anthropic"}}')
    r = ClaudeCode().inspect(ctx(home))
    assert r.state == core.MANUAL


def test_service_unit_quotes_and_escapes(home, monkeypatch):
    monkeypatch.setattr(core, "guard_exe", lambda: "/opt/my tools/100%/llm-secret-guard")
    monkeypatch.setattr(core.shutil, "which", lambda n, path=None: "/usr/bin/systemctl")
    monkeypatch.setattr(core.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 0})())
    (kind, path, content, _), why = core.service_plan(ctx(home))
    assert b'ExecStart="/opt/my tools/100%%/llm-secret-guard" run --quiet' in content
    c = ctx(home); c.system = "darwin"
    monkeypatch.setattr(core, "guard_exe", lambda: "/a&b/llm-secret-guard")
    (kind, path, content, _), why = core.service_plan(c)
    assert b"/a&amp;b/llm-secret-guard" in content


def test_malformed_port_in_config_does_not_crash(home):
    core.apply([core.FileEdit(core.guard_config_path(), b'{"port": "abc"}', "c")])
    assert core.Ctx.make().port == 8787
    core.apply([core.FileEdit(core.guard_config_path(), b'{"port": true}', "c")])
    assert core.Ctx.make().port == 8787 and "--port" not in core.run_args_from_config([])
