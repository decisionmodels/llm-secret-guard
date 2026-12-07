"""Cline CLI adapter: providers.json baseUrl."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import cline as mod

KEY = "sk-test-0123456789abcdef"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8797, **env):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "/nonexistent", **env}, upstreams={})


def write(home, provider, settings, indent=2, newline=True, **extra):
    f = home / ".cline" / "data" / "settings" / "providers.json"
    f.parent.mkdir(parents=True)
    d = {"version": 1, "lastUsedProvider": provider, "modes": {},
         "providers": {provider: {"settings": {"provider": provider, **settings}, "updatedAt": "2026-12-07T16:48:10.318Z"}}, **extra}
    f.write_text(json.dumps(d, indent=indent) + ("\n" if newline else ""))
    return f


A = mod.Cline()


def test_detect(home):
    assert not A.detect(ctx(home))
    (home / ".cline").mkdir()
    assert A.detect(ctx(home))


def test_default_openai_gets_guard_url_and_key_is_untouched(home):
    f = write(home, "openai-compatible", {"apiKey": KEY, "model": "gpt-4.1-mini"})
    r = A.inspect(ctx(home))
    assert r.state == core.CHANGE and len(r.edits) == 1
    new = json.loads(r.edits[0].new)
    s = new["providers"]["openai-compatible"]["settings"]
    assert s["baseUrl"] == "http://127.0.0.1:8797/openai/v1" and s["apiKey"] == KEY and s["model"] == "gpt-4.1-mini"
    assert list(s) == ["provider", "apiKey", "model", "baseUrl"]
    assert new["lastUsedProvider"] == "openai-compatible"
    assert r.edits[0].new.endswith(b"\n") and b'\n  "version"' in r.edits[0].new  # indent and newline kept
    assert KEY.encode() in r.edits[0].new and r.edits[0].path == str(f)


def test_existing_url_is_mapped_and_in_place(home):
    write(home, "openai-compatible", {"baseUrl": "https://api.openai.com/v1", "apiKey": KEY, "model": "m"}, indent=4, newline=False)
    r = A.inspect(ctx(home))
    assert r.state == core.CHANGE
    assert not r.edits[0].new.endswith(b"\n") and b'\n    "version"' in r.edits[0].new
    s = json.loads(r.edits[0].new)["providers"]["openai-compatible"]["settings"]
    assert list(s) == ["provider", "baseUrl", "apiKey", "model"] and s["baseUrl"].endswith("/openai/v1")


def test_roundtrip_is_exact_apart_from_url(home):
    f = write(home, "openai-compatible", {"apiKey": KEY, "model": "m"})
    old = f.read_text()
    r = A.inspect(ctx(home))
    assert r.edits[0].new.decode().replace(',\n        "baseUrl": "http://127.0.0.1:8797/openai/v1"', "") == old


@pytest.mark.parametrize("prov,route", [("anthropic", "/anthropic/v1"), ("openrouter", "/openrouter/v1"),
                                        ("gemini", "/gemini/v1beta"), ("openai-native", "/openai/v1")])
def test_other_providers(home, prov, route):
    write(home, prov, {"apiKey": KEY})
    r = A.inspect(ctx(home))
    assert r.state == core.CHANGE
    assert json.loads(r.edits[0].new)["providers"][prov]["settings"]["baseUrl"] == "http://127.0.0.1:8797" + route


def test_custom_https_registers_upstream(home):
    write(home, "deepseek", {"baseUrl": "https://api.deepseek.com/v1"})
    c = ctx(home)
    r = A.inspect(c)
    assert r.state == core.CHANGE and c.new_upstreams == {"api-deepseek-com": "https://api.deepseek.com"}


def test_already_guarded_no_edit(home):
    write(home, "openai-compatible", {"baseUrl": "http://127.0.0.1:8797/openai/v1"})
    r = A.inspect(ctx(home))
    assert r.state == core.GUARDED and not r.edits


def test_local_model(home):
    write(home, "openai-compatible", {"baseUrl": "http://localhost:11434/v1"})
    assert A.inspect(ctx(home)).state == core.LOCAL
    (home / ".cline").rename(home / ".cline2")
    write(home, "ollama", {})
    assert A.inspect(ctx(home)).state == core.LOCAL


def test_cline_account_provider_cannot(home):
    write(home, "cline", {"model": "x"})
    assert A.inspect(ctx(home)).state == core.CANNOT


def test_unknown_provider_manual(home):
    write(home, "weirdcloud", {})
    r = A.inspect(ctx(home))
    assert r.state == core.MANUAL and "baseUrl" in r.manual


def test_plain_http_remote_manual(home):
    write(home, "openai-compatible", {"baseUrl": "http://example.com/v1"})
    assert A.inspect(ctx(home)).state == core.MANUAL


def test_missing_or_empty_config_manual(home):
    assert A.inspect(ctx(home)).state == core.MANUAL
    f = home / ".cline" / "data" / "settings" / "providers.json"
    f.parent.mkdir(parents=True)
    f.write_text("")
    assert A.inspect(ctx(home)).state == core.MANUAL


def test_comments_raise_config_error(home):
    f = home / ".cline" / "data" / "settings" / "providers.json"
    f.parent.mkdir(parents=True)
    f.write_text('{ // c\n "version": 1}')
    with pytest.raises(core.ConfigError):
        A.inspect(ctx(home))


def test_env_overrides(home, tmp_path):
    assert A.settings_path(ctx(home, CLINE_PROVIDER_SETTINGS_PATH="/x/p.json")) == "/x/p.json"
    assert A.settings_path(ctx(home, CLINE_DATA_DIR="/d")) == "/d/settings/providers.json"
    assert A.settings_path(ctx(home, CLINE_DIR="/c")) == "/c/data/settings/providers.json"


def test_apply_and_undo_byte_exact(home):
    f = write(home, "openai-compatible", {"apiKey": KEY, "model": "m"})
    orig = f.read_bytes()
    core.apply(A.inspect(ctx(home)).edits)
    assert f.read_bytes() != orig and json.loads(f.read_bytes())["providers"]["openai-compatible"]["settings"]["apiKey"] == KEY
    assert A.inspect(ctx(home)).state == core.GUARDED
    core.undo(log=lambda s: None)
    assert f.read_bytes() == orig


def test_vscode_extension_is_manual(home):
    e = mod.ClineExtension()
    assert not e.detect(ctx(home))
    (home / ".vscode" / "extensions" / "saoudrizwan.claude-dev-3.1.0").mkdir(parents=True)
    assert e.detect(ctx(home))
    r = e.inspect(ctx(home))
    assert r.state == core.MANUAL and "127.0.0.1:8797/openai/v1" in r.manual
