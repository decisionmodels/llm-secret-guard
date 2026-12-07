"""Zed adapter: language_models.<provider>.api_url in settings.json (JSONC -> manual)."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import zed as mod

A = mod.Zed()
G = "http://127.0.0.1:8797"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, system="linux", **env):
    return core.Ctx(home=str(home), port=8797, system=system, wsl=False, env={"HOME": str(home), "PATH": "/nonexistent", **env}, upstreams={})


def put(home, d, raw=None):
    f = home / ".config" / "zed" / "settings.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(raw if raw is not None else json.dumps(d, indent=2) + "\n")
    return f


def test_paths_per_os(home):
    assert A.settings_path(ctx(home)) == str(home / ".config/zed/settings.json")
    assert A.settings_path(ctx(home, "darwin")) == str(home / ".config/zed/settings.json")
    assert A.settings_path(ctx(home, "linux", XDG_CONFIG_HOME="/x")) == "/x/zed/settings.json"
    assert A.settings_path(ctx(home, "windows", APPDATA="C:\\Users\\u\\AppData\\Roaming")).endswith("Zed/settings.json")


def test_detect(home):
    assert not A.detect(ctx(home))
    put(home, {})
    assert A.detect(ctx(home))


def test_default_provider_openai_changes(home):
    put(home, {"theme": "One Dark", "agent": {"default_model": {"provider": "openai", "model": "gpt-4.1-mini"}}})
    r = A.inspect(ctx(home))
    assert r.state == core.CHANGE
    d = json.loads(r.edits[0].new)
    assert d["language_models"] == {"openai": {"api_url": f"{G}/openai/v1"}} and d["theme"] == "One Dark"
    assert list(d) == ["theme", "agent", "language_models"] and r.edits[0].new.endswith(b"\n")


def test_existing_api_url_mapped_and_other_settings_kept(home):
    put(home, {"language_models": {"anthropic": {"api_url": "https://api.anthropic.com", "available_models": [{"name": "x", "max_tokens": 1}]}}})
    d = json.loads(A.inspect(ctx(home)).edits[0].new)
    assert d["language_models"]["anthropic"] == {"api_url": f"{G}/anthropic", "available_models": [{"name": "x", "max_tokens": 1}]}


def test_google_and_openrouter(home):
    put(home, {"language_models": {"google": {"available_models": []}, "openrouter": {"api_url": "https://openrouter.ai/api/v1"}}})
    d = json.loads(A.inspect(ctx(home)).edits[0].new)["language_models"]
    assert d["google"]["api_url"] == f"{G}/gemini" and d["openrouter"]["api_url"] == f"{G}/openrouter/v1"


def test_openai_compatible_custom(home):
    put(home, {"language_models": {"openai_compatible": {"DeepSeek": {"api_url": "https://api.deepseek.com/v1", "available_models": []}}}})
    c = ctx(home)
    r = A.inspect(c)
    assert json.loads(r.edits[0].new)["language_models"]["openai_compatible"]["DeepSeek"]["api_url"] == f"{G}/u/api-deepseek-com/v1"
    assert c.new_upstreams


def test_already_guarded(home):
    put(home, {"language_models": {"openai": {"api_url": f"{G}/openai/v1"}}})
    r = A.inspect(ctx(home))
    assert r.state == core.GUARDED and not r.edits


def test_local_models(home):
    put(home, {"agent": {"default_model": {"provider": "ollama", "model": "l"}}})
    assert A.inspect(ctx(home)).state == core.LOCAL


def test_hosted_zed_models_cannot(home):
    put(home, {"agent": {"default_model": {"provider": "zed.dev", "model": "claude"}}})
    r = A.inspect(ctx(home))
    assert r.state == core.CANNOT and "hosted" in r.detail
    put(home, {"theme": "x"})
    assert A.inspect(ctx(home)).state == core.CANNOT


def test_comments_raise_config_error(home):
    put(home, None, '// Zed settings\n{\n  // theme\n  "theme": "One Dark"\n}\n')
    with pytest.raises(core.ConfigError):
        A.inspect(ctx(home))


def test_missing_file_manual_with_snippet(home):
    r = A.inspect(ctx(home))
    assert r.state == core.MANUAL
    assert '"api_url": "http://127.0.0.1:8797/openai/v1"' in r.manual and "cannot be guarded" in r.manual


def test_apply_undo_byte_exact(home):
    f = put(home, {"agent": {"default_model": {"provider": "anthropic", "model": "c"}}})
    orig = f.read_bytes()
    core.apply(A.inspect(ctx(home)).edits)
    assert A.inspect(ctx(home)).state == core.GUARDED
    core.undo(log=lambda s: None)
    assert f.read_bytes() == orig
