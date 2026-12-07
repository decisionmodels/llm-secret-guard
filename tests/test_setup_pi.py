"""pi adapter: providers.<id>.baseUrl in ~/.pi/agent/models.json."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents.pi import Pi

AD = Pi()


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8787, env=None):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "", **(env or {})}, upstreams={})


def models(home):
    return home / ".pi" / "agent" / "models.json"


def write(p, text):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text if isinstance(text, str) else json.dumps(text))


def new(r):
    return json.loads(r.edits[0].new)


def test_detect(home, tmp_path):
    assert not AD.detect(ctx(home))
    (home / ".pi" / "agent").mkdir(parents=True)
    assert AD.detect(ctx(home))
    other = tmp_path / "piagent"
    other.mkdir()
    c = ctx(tmp_path / "nohome", env={"PI_CODING_AGENT_DIR": str(other)})
    assert AD.detect(c) and AD.models_path(c) == str(other / "models.json")


def test_default_provider_from_settings(home):
    write(home / ".pi" / "agent" / "settings.json", {"defaultProvider": "openai", "defaultModel": "gpt-4.1-mini"})
    r = AD.inspect(ctx(home, 8797))
    assert r.state == core.CHANGE and r.edits[0].path == str(models(home))
    assert new(r) == {"providers": {"openai": {"baseUrl": "http://127.0.0.1:8797/openai/v1"}}}


def test_missing_everything_defaults_to_anthropic_and_openai(home):
    r = AD.inspect(ctx(home))
    assert new(r)["providers"] == {"anthropic": {"baseUrl": "http://127.0.0.1:8787/anthropic"},
                                   "openai": {"baseUrl": "http://127.0.0.1:8787/openai/v1"}}


def test_auth_json_keys_and_env_choose_providers_secrets_not_read(home):
    write(home / ".pi" / "agent" / "auth.json", {"google": {"type": "api_key", "key": "SECRETVAL"},
                                                  "openai-codex": {"type": "oauth", "access": "SECRETVAL"}})
    r = AD.inspect(ctx(home, env={"OPENROUTER_API_KEY": "x"}))
    assert set(new(r)["providers"]) == {"google", "openrouter"}
    assert new(r)["providers"]["google"]["baseUrl"] == "http://127.0.0.1:8787/gemini/v1beta"
    assert "openai-codex" in r.detail and "not routed" in r.detail
    assert "SECRETVAL" not in r.detail + r.edits[0].new.decode()


def test_existing_models_json_is_preserved(home):
    orig = {"providers": {"ollama": {"baseUrl": "http://localhost:11434/v1", "api": "openai-completions", "apiKey": "ollama",
                                      "models": [{"id": "llama3.1:8b"}]},
                          "openai": {"apiKey": "OPENAI_API_KEY", "models": [{"id": "x"}]}}, "other": 1}
    write(models(home), json.dumps(orig, indent=4))
    r = AD.inspect(ctx(home))
    d = new(r)
    assert d["providers"]["ollama"] == orig["providers"]["ollama"] and d["other"] == 1
    assert d["providers"]["openai"] == {"apiKey": "OPENAI_API_KEY", "models": [{"id": "x"}],
                                        "baseUrl": "http://127.0.0.1:8787/openai/v1"}
    assert r.edits[0].new.decode().startswith('{\n    "providers"')       # 4-space indent kept


def test_custom_provider_base_url_mapped(home):
    write(models(home), {"providers": {"my-proxy": {"baseUrl": "https://proxy.example.com/v1", "api": "openai-completions"}}})
    c = ctx(home)
    r = AD.inspect(c)
    assert new(r)["providers"]["my-proxy"]["baseUrl"] == "http://127.0.0.1:8787/u/proxy-example-com/v1"
    assert c.new_upstreams


def test_guarded_and_local(home):
    write(models(home), {"providers": {"openai": {"baseUrl": "http://127.0.0.1:8787/openai/v1"},
                                       "anthropic": {"baseUrl": "http://127.0.0.1:8787/anthropic"}}})
    r = AD.inspect(ctx(home))
    assert r.state == core.GUARDED and not r.edits
    write(models(home), {"providers": {"ollama": {"baseUrl": "http://localhost:11434/v1"}}})
    assert AD.inspect(ctx(home)).state == core.LOCAL


def test_comments_raise_config_error(home):
    write(models(home), '{\n // no\n "providers": {}\n}')
    with pytest.raises(core.ConfigError):
        AD.inspect(ctx(home))
    assert "models.json" in AD.manual_hint(ctx(home))


def test_apply_undo_removes_created_file(home):
    core.apply(AD.inspect(ctx(home)).edits)
    assert models(home).exists()
    core.undo()
    assert not models(home).exists()
