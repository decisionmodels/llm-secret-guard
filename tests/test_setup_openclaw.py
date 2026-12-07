"""OpenClaw adapter: models.providers.<built-in>.baseUrl in openclaw.json."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import openclaw

G = "http://127.0.0.1:8787"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".openclaw").mkdir(parents=True)
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, **env):
    return core.Ctx(home=str(home), port=8787, system="linux", wsl=False, env={"HOME": str(home), **env}, upstreams={})


def run(home, content, **env):
    p = home / ".openclaw" / "openclaw.json"
    p.write_text(content if isinstance(content, str) else json.dumps(content))
    r = openclaw.ADAPTERS[0].inspect(ctx(home, **env))
    return r, (json.loads(r.edits[0].new) if r.edits else None)


BASE = {"agents": {"defaults": {"model": {"primary": "openai/gpt-4.1-mini"}}}, "gateway": {"port": 19001}}


def test_builtin_openai_gets_base_url_and_rest_is_preserved(home):
    r, new = run(home, BASE)
    assert r.state == core.CHANGE
    assert new["models"]["providers"]["openai"] == {"baseUrl": G + "/openai/v1"}
    assert new["agents"] == BASE["agents"] and new["gateway"] == BASE["gateway"]


def test_existing_provider_entry_keeps_its_key_reference(home):
    d = {**BASE, "models": {"mode": "merge", "providers": {"openai": {"apiKey": "${OPENAI_API_KEY}", "api": "openai-responses"}}}}
    r, new = run(home, d)
    assert new["models"]["providers"]["openai"] == {"apiKey": "${OPENAI_API_KEY}", "api": "openai-responses", "baseUrl": G + "/openai/v1"}
    assert new["models"]["mode"] == "merge"


def test_several_providers_fallbacks_and_agent_list(home):
    d = {"agents": {"defaults": {"model": {"primary": "anthropic/claude-x", "fallbacks": ["openrouter/a/b"]},
                                "models": {"google/gemini-x": {}}},
                    "list": [{"id": "w", "model": "openai/gpt-x"}]}}
    r, new = run(home, d)
    p = new["models"]["providers"]
    assert p["anthropic"]["baseUrl"] == G + "/anthropic" and p["openrouter"]["baseUrl"] == G + "/openrouter/v1"
    assert p["google"]["baseUrl"] == G + "/gemini/v1beta" and p["openai"]["baseUrl"] == G + "/openai/v1"


def test_custom_provider_url_is_mapped(home):
    d = {"agents": {"defaults": {"model": {"primary": "mine/m"}}},
         "models": {"providers": {"mine": {"baseUrl": "https://api.example.com/v1", "apiKey": "${K}", "models": [{"id": "m"}]}}}}
    r, new = run(home, d)
    assert new["models"]["providers"]["mine"]["baseUrl"] == G + "/u/api-example-com/v1"
    assert new["models"]["providers"]["mine"]["models"] == [{"id": "m"}]


def test_guarded_local_and_uncovered(home):
    r, _ = run(home, {**BASE, "models": {"providers": {"openai": {"baseUrl": G + "/openai/v1"}}}})
    assert r.state == core.GUARDED and not r.edits
    r, _ = run(home, {"agents": {"defaults": {"model": {"primary": "ollama/llama3"}}}})
    assert r.state == core.LOCAL
    r, new = run(home, {"agents": {"defaults": {"model": {"primary": "openai/x", "fallbacks": ["openai-codex/y"]}}}})
    assert r.state == core.CHANGE and "openai-codex" in r.detail
    r, _ = run(home, {"agents": {"defaults": {"model": {"primary": "openai-codex/y"}}}})
    assert r.state == core.MANUAL


def test_json5_and_missing_config_are_manual_with_cli_commands(home):
    r, _ = run(home, "{\n  // my config\n  agents: { defaults: { model: { primary: 'openai/x' } } },\n}\n")
    assert r.state == core.MANUAL and f"openclaw config set models.providers.openai.baseUrl {G}/openai/v1" in r.manual
    (home / ".openclaw" / "openclaw.json").unlink()
    r = openclaw.ADAPTERS[0].inspect(ctx(home))
    assert r.state == core.MANUAL and "openclaw config set" in r.manual
    r, _ = run(home, {"gateway": {"port": 1}})
    assert r.state == core.MANUAL


def test_paths_and_detect(home, tmp_path):
    a = openclaw.ADAPTERS[0]
    assert a.config_path(ctx(home)).endswith(".openclaw/openclaw.json")
    assert a.config_path(ctx(home, OPENCLAW_STATE_DIR="/s")) == "/s/openclaw.json"
    assert a.config_path(ctx(home, OPENCLAW_CONFIG_PATH="/c/x.json", OPENCLAW_STATE_DIR="/s")) == "/c/x.json"
    assert a.detect(ctx(home)) and not a.detect(ctx(tmp_path / "none", PATH=""))
