"""Kilo Code CLI adapter: same schema as OpenCode, files in ~/.config/kilo."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents.kilo import Kilo

AD = Kilo()


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8787, env=None):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "", **(env or {})}, upstreams={})


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


KJ = lambda h: h / ".config" / "kilo" / "kilo.json"
KC = lambda h: h / ".config" / "kilo" / "kilo.jsonc"


def test_detect(home, tmp_path):
    assert not AD.detect(ctx(home))
    (home / ".config" / "kilo").mkdir(parents=True)
    assert AD.detect(ctx(home))
    b = tmp_path / "bin"
    b.mkdir()
    (b / "kilo").write_text("x")
    (b / "kilo").chmod(0o755)
    assert AD.detect(ctx(tmp_path / "other", env={"PATH": str(b)}))


def test_openai_provider_keeps_key_reference(home):
    orig = '{\n  "$schema": "https://app.kilo.ai/config.json",\n  "model": "openai/gpt-5.4-mini",\n' \
           '  "provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}\n}\n'
    write(KJ(home), orig)
    r = AD.inspect(ctx(home, 8797))
    assert r.state == core.CHANGE and r.edits[0].path == str(KJ(home))
    d = json.loads(r.edits[0].new)
    assert d["provider"]["openai"]["options"] == {"apiKey": "{env:OPENAI_API_KEY}", "baseURL": "http://127.0.0.1:8797/openai/v1"}
    assert d["model"] == "openai/gpt-5.4-mini" and set(d["provider"]) == {"openai"}


def test_guarded_no_edit(home):
    write(KJ(home), json.dumps({"provider": {"openai": {"options": {"baseURL": "http://127.0.0.1:8787/openai/v1"}}}}))
    r = AD.inspect(ctx(home))
    assert r.state == core.GUARDED and not r.edits


def test_comments_manual(home):
    write(KC(home), '{\n  // hello\n  "model": "x"\n}\n')
    with pytest.raises(core.ConfigError):
        AD.inspect(ctx(home))
    assert "kilo" in AD.manual_hint(ctx(home))


def test_autocreated_jsonc_is_edited(home):
    write(KC(home), '{\n  "$schema": "https://app.kilo.ai/config.json"\n}')
    r = AD.inspect(ctx(home))
    assert r.state == core.CHANGE and r.edits[0].path == str(KC(home))   # existing kilo.jsonc, no second file
    assert set(json.loads(r.edits[0].new)["provider"]) == {"anthropic", "openai"}


def test_missing_config_creates_kilo_json(home):
    r = AD.inspect(ctx(home))
    assert r.state == core.CHANGE and r.edits[0].path == str(KJ(home))


def test_opencode_named_file_in_kilo_dir_is_read(home):
    write(home / ".config" / "kilo" / "opencode.json",
          json.dumps({"provider": {"openrouter": {"options": {"baseURL": "https://openrouter.ai/api/v1"}}}}))
    r = AD.inspect(ctx(home))
    assert r.state == core.CHANGE and r.edits[0].path.endswith("opencode.json")
    assert json.loads(r.edits[0].new)["provider"]["openrouter"]["options"]["baseURL"] == "http://127.0.0.1:8787/openrouter/v1"


def test_kilo_env_config_dir_and_file(home, tmp_path):
    d = tmp_path / "kd"
    write(d / "kilo.json", json.dumps({"provider": {"openai": {"options": {"baseURL": "https://api.openai.com/v1"}}}}))
    r = AD.inspect(ctx(home, env={"KILO_CONFIG_DIR": str(d)}))
    assert {e.path for e in r.edits} == {str(d / "kilo.json")}


def test_chatgpt_login_note_and_no_secret_in_output(home):
    write(home / ".local" / "share" / "kilo" / "auth.json",
          json.dumps({"openai": {"type": "oauth", "refresh": "SECRETVAL", "access": "SECRETVAL", "expires": 1},
                      "anthropic": {"type": "api", "key": "SECRETVAL"}}))
    r = AD.inspect(ctx(home))
    assert "openai" not in json.loads(r.edits[0].new)["provider"]
    assert "SECRETVAL" not in r.detail + r.edits[0].new.decode()


def test_apply_undo_roundtrip(home):
    write(KJ(home), '{\n  "model": "openai/gpt-5.4-mini"\n}\n')
    before = KJ(home).read_bytes()
    core.apply(AD.inspect(ctx(home)).edits)
    core.undo()
    assert KJ(home).read_bytes() == before
