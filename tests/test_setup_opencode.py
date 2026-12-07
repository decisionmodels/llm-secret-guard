"""OpenCode adapter: provider.<id>.options.baseURL in opencode.json."""
import json
import os

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents.opencode import OpenCode, dump_like

AD = OpenCode()


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8787, env=None):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "", **(env or {})}, upstreams={})


def cfg_path(home):
    return home / ".config" / "opencode" / "opencode.json"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def auth(home, d):
    write(home / ".local" / "share" / "opencode" / "auth.json", json.dumps(d))


def new_json(r, i=0):
    return json.loads(r.edits[i].new)


def test_detect(home):
    assert not AD.detect(ctx(home))
    (home / ".config" / "opencode").mkdir(parents=True)
    assert AD.detect(ctx(home))


def test_detect_binary(home, tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    (b / "opencode").write_text("#!/bin/sh\n")
    (b / "opencode").chmod(0o755)
    assert AD.detect(ctx(home, env={"PATH": str(b)}))


def test_openai_key_login_keeps_other_settings(home):
    write(cfg_path(home), '{\n  "$schema": "https://opencode.ai/config.json",\n  "model": "openai/gpt-5.4-mini",\n'
          '  "provider": {"openai": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}\n}\n')
    r = AD.inspect(ctx(home, 8797))
    assert r.state == core.CHANGE and len(r.edits) == 1
    d = new_json(r)
    assert d["provider"]["openai"]["options"] == {"apiKey": "{env:OPENAI_API_KEY}", "baseURL": "http://127.0.0.1:8797/openai/v1"}
    assert d["model"] == "openai/gpt-5.4-mini" and d["$schema"].startswith("https://")
    assert "anthropic" not in d["provider"]          # only providers the user has
    assert r.edits[0].path == str(cfg_path(home))


def test_already_guarded_no_edit(home):
    write(cfg_path(home), json.dumps({"provider": {"openai": {"options": {"baseURL": "http://127.0.0.1:8787/openai/v1"}}}}))
    r = AD.inspect(ctx(home))
    assert r.state == core.GUARDED and not r.edits


def test_existing_baseurl_is_mapped_in_place(home):
    write(cfg_path(home), json.dumps({"provider": {"chutes": {"npm": "@ai-sdk/openai-compatible",
                                                              "options": {"baseURL": "https://llm.chutes.ai/v1", "apiKey": "k"}},
                                                  "openrouter": {"options": {"baseURL": "https://openrouter.ai/api/v1"}}}}))
    r = AD.inspect(ctx(home))
    assert r.state == core.CHANGE
    p = new_json(r)["provider"]
    assert p["chutes"]["options"]["baseURL"] == "http://127.0.0.1:8787/chutes/v1"
    assert p["chutes"]["options"]["apiKey"] == "k" and p["chutes"]["npm"] == "@ai-sdk/openai-compatible"
    assert p["openrouter"]["options"]["baseURL"] == "http://127.0.0.1:8787/openrouter/v1"


def test_custom_https_provider_registers_upstream(home):
    write(cfg_path(home), json.dumps({"provider": {"deepseek": {"options": {"baseURL": "https://api.deepseek.com/v1"}}}}))
    c = ctx(home)
    r = AD.inspect(c)
    assert new_json(r)["provider"]["deepseek"]["options"]["baseURL"] == "http://127.0.0.1:8787/u/api-deepseek-com/v1"
    assert c.new_upstreams == {"api-deepseek-com": "https://api.deepseek.com"}


def test_local_model_is_local(home):
    write(cfg_path(home), json.dumps({"provider": {"litellm": {"options": {"baseURL": "http://localhost:4000/v1"}}}}))
    r = AD.inspect(ctx(home))
    assert r.state == core.LOCAL and not r.edits


def test_comments_raise_config_error(home):
    write(cfg_path(home), '{\n  // my config\n  "model": "x"\n}\n')
    with pytest.raises(core.ConfigError):
        AD.inspect(ctx(home))
    assert "provider" in AD.manual_hint(ctx(home))


def test_jsonc_without_comments_is_edited(home):
    p = home / ".config" / "opencode" / "opencode.jsonc"
    write(p, '{\n  "$schema": "https://opencode.ai/config.json"\n}')
    r = AD.inspect(ctx(home))
    assert r.state == core.CHANGE and r.edits[0].path == str(p)
    assert set(new_json(r)["provider"]) == {"anthropic", "openai"}


def test_missing_config_adds_anthropic_and_openai(home):
    r = AD.inspect(ctx(home, 9000))
    assert r.state == core.CHANGE and r.edits[0].path == str(cfg_path(home))
    p = new_json(r)["provider"]
    assert p["anthropic"]["options"]["baseURL"] == "http://127.0.0.1:9000/anthropic/v1"
    assert p["openai"]["options"]["baseURL"] == "http://127.0.0.1:9000/openai/v1"


def test_auth_json_keys_choose_providers(home):
    auth(home, {"google": {"type": "api", "key": "SECRET"}, "openrouter": {"type": "api", "key": "SECRET"}})
    r = AD.inspect(ctx(home))
    p = new_json(r)["provider"]
    assert set(p) == {"google", "openrouter"}
    assert p["google"]["options"]["baseURL"] == "http://127.0.0.1:8787/gemini/v1beta"
    assert "SECRET" not in r.edits[0].new.decode() and "SECRET" not in r.detail


def test_env_key_selects_provider(home):
    r = AD.inspect(ctx(home, env={"ANTHROPIC_API_KEY": "x"}))
    assert set(new_json(r)["provider"]) == {"anthropic"}


def test_openai_chatgpt_login_is_not_overridden(home):
    auth(home, {"openai": {"type": "oauth", "refresh": "r", "access": "a", "expires": 1}, "anthropic": {"type": "api", "key": "k"}})
    r = AD.inspect(ctx(home))
    assert r.state == core.CHANGE
    p = new_json(r)["provider"]
    assert "openai" not in p and "anthropic" in p
    assert "ChatGPT login" in r.detail


def test_only_chatgpt_login_is_manual(home):
    auth(home, {"openai": {"type": "oauth", "refresh": "r", "access": "a", "expires": 1}})
    r = AD.inspect(ctx(home))
    assert r.state == core.MANUAL and not r.edits
    assert "API key" in r.manual


def test_unknown_logged_in_provider_is_reported(home):
    auth(home, {"opencode": {"type": "api", "key": "k"}, "openai": {"type": "api", "key": "k"}})
    r = AD.inspect(ctx(home))
    assert "opencode" in r.detail and set(new_json(r)["provider"]) == {"openai"}


def test_env_config_and_xdg(home, tmp_path):
    x = tmp_path / "xdg"
    write(x / "opencode" / "opencode.json", "{}")
    extra = tmp_path / "extra.json"
    write(extra, json.dumps({"provider": {"openai": {"options": {"baseURL": "https://api.openai.com/v1"}}}}))
    r = AD.inspect(ctx(home, env={"XDG_CONFIG_HOME": str(x), "OPENCODE_CONFIG": str(extra)}))
    assert {e.path for e in r.edits} == {str(extra)}      # the provider with a baseURL is edited where it is defined
    assert json.loads(next(e for e in r.edits if e.path == str(extra)).new)["provider"]["openai"]["options"]["baseURL"].startswith("http://127.0.0.1")


def test_non_https_remote_url_not_touched(home):
    write(cfg_path(home), json.dumps({"provider": {"x": {"options": {"baseURL": "http://example.com/v1"}}}}))
    r = AD.inspect(ctx(home))
    assert r.state == core.MANUAL and not r.edits


def test_indent_and_newline_preserved():
    raw = b'{\n    "a": 1\n}'
    assert dump_like(raw, {"a": 1, "b": 2}) == b'{\n    "a": 1,\n    "b": 2\n}'
    assert dump_like(b'{\n\t"a": 1\n}\n', {"a": 1}).endswith(b"}\n")


def test_apply_undo_roundtrip(home):
    write(cfg_path(home), '{\n  "model": "openai/gpt-5.4-mini"\n}\n')
    before = cfg_path(home).read_bytes()
    r = AD.inspect(ctx(home))
    core.apply(r.edits)
    assert cfg_path(home).read_bytes() != before
    core.undo()
    assert cfg_path(home).read_bytes() == before
