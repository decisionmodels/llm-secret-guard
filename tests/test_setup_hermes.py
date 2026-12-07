"""Hermes adapter: line-exact edit of the model: block in config.yaml."""
import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import hermes

G = "http://127.0.0.1:8787"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".hermes").mkdir(parents=True)
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, **env):
    return core.Ctx(home=str(home), port=8787, system="linux", wsl=False, env={"HOME": str(home), **env}, upstreams={})


def run(home, text, **env):
    (home / ".hermes" / "config.yaml").write_text(text)
    c = ctx(home, **env)
    r = hermes.ADAPTERS[0].inspect(c)
    new = r.edits[0].new.decode() if r.edits else None
    return r, new


def test_replace_base_url_keeps_everything_else(home):
    old = ("# mine\nmodel:\n  default: gpt-4.1-mini   # cheap\n  provider: custom\n"
           "  base_url: \"https://api.openai.com/v1\"  # direct\n  key_env: OPENAI_API_KEY\nterminal:\n  backend: local\n")
    r, new = run(home, old)
    assert r.state == core.CHANGE
    assert new == old.replace("https://api.openai.com/v1", G + "/openai/v1")


def test_insert_base_url_after_provider(home):
    old = "model:\n  default: claude-x\n  provider: anthropic\n  api_mode: anthropic_messages\nother: 1\n"
    r, new = run(home, old)
    assert r.state == core.CHANGE
    assert new == "model:\n  default: claude-x\n  provider: anthropic\n  base_url: " + G + "/anthropic\n  api_mode: anthropic_messages\nother: 1\n"


def test_codex_oauth_maps_to_chatgpt_route(home):
    r, new = run(home, "model:\n  default: gpt-6\n  provider: openai-codex\n  base_url: https://chatgpt.com/backend-api/codex\n")
    assert r.state == core.CHANGE and f"base_url: {G}/chatgpt\n" in new


def test_already_guarded_and_local(home):
    r, _ = run(home, f"model:\n  provider: custom\n  base_url: {G}/openai/v1\n")
    assert r.state == core.GUARDED and not r.edits
    r, _ = run(home, "model:\n  provider: custom\n  base_url: http://127.0.0.1:11434/v1\n")
    assert r.state == core.LOCAL


def test_openrouter_needs_env_key(home):
    old = "model:\n  default: x/y\n  provider: openrouter\n"
    r, _ = run(home, old)
    assert r.state == core.MANUAL and "credential pool" in r.detail
    r, new = run(home, old, OPENROUTER_API_KEY="k")
    assert r.state == core.CHANGE and f"base_url: {G}/openrouter/v1" in new
    (home / ".hermes" / ".env").write_text("OPENROUTER_API_KEY=abc\n")
    r, _ = run(home, old)
    assert r.state == core.CHANGE


def test_unknown_provider_without_url_and_named_provider_are_manual(home):
    r, _ = run(home, "model:\n  provider: zai\n")
    assert r.state == core.MANUAL and r.manual
    r, _ = run(home, "model:\n  provider: mine\n  base_url: https://x.example.com/v1\nproviders:\n  mine:\n    base_url: https://x.example.com/v1\n")
    assert r.state == core.MANUAL
    r, _ = run(home, "model:\n  provider: custom\n  base_url: http://remote.example.com/v1\n")
    assert r.state == core.MANUAL


def test_registered_provider_with_explicit_url_goes_through_custom_upstream(home):
    r, new = run(home, "model:\n  provider: deepseek\n  base_url: https://api.deepseek.com/v1\n")
    assert r.state == core.CHANGE and f"base_url: {G}/u/api-deepseek-com/v1" in new


def test_yaml_we_cannot_edit_is_manual(home):
    for old in ("model: gpt-4\n", "model:\n  provider: &p custom\n  base_url: https://a.example.com/v1\n",
                "model:\n  provider: custom\n  base_url: >\n    https://a.example.com\n", "other: 1\n"):
        r, _ = run(home, old)
        assert r.state == core.MANUAL, old


def test_crlf_and_missing_newline_at_end(home):
    r, new = run(home, "model:\r\n  provider: anthropic\r\n  default: m")
    assert new == "model:\r\n  provider: anthropic\r\n  base_url: " + G + "/anthropic\r\n  default: m"
    r, new = run(home, "model:\r\n  provider: anthropic")
    assert new == "model:\r\n  provider: anthropic\r\n  base_url: " + G + "/anthropic\r\n"


def test_missing_config_manual_and_detect(home, tmp_path):
    a = hermes.ADAPTERS[0]
    c = ctx(home)
    assert a.detect(c)                                   # ~/.hermes exists
    assert a.inspect(c).state == core.MANUAL
    assert not a.detect(ctx(tmp_path / "empty", PATH=""))


def test_hermes_home_env_and_windows(home, tmp_path):
    a = hermes.ADAPTERS[0]
    assert a.config_path(ctx(home, HERMES_HOME="/x/h")) == "/x/h/config.yaml"
    c = core.Ctx(home="C:/u", port=1, system="windows", wsl=False, env={"LOCALAPPDATA": "C:/L"}, upstreams={})
    assert a.config_path(c).replace("\\", "/") == "C:/L/hermes/config.yaml"
