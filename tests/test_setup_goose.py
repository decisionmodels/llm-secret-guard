"""Goose adapter: top-level keys in config.yaml, edited line by line."""
import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import goose as mod


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".config" / "goose").mkdir(parents=True)
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8797, system="linux", **env):
    return core.Ctx(home=str(home), port=port, system=system, wsl=False, env={"HOME": str(home), "PATH": "/nonexistent", **env}, upstreams={})


def run(home, content, **kw):
    (home / ".config" / "goose" / "config.yaml").write_text(content)
    r = mod.Goose().inspect(ctx(home, **kw))
    return r, (r.edits[0].new.decode() if r.edits else None)


EXT = "extensions:\n  developer:\n    enabled: true\n    type: builtin\n"


def test_openai_defaults_append_host_and_path(home):
    old = f"GOOSE_PROVIDER: openai\nGOOSE_MODEL: gpt-4.1-mini\n{EXT}"
    r, new = run(home, old)
    assert r.state == core.CHANGE
    assert new == old + "OPENAI_HOST: http://127.0.0.1:8797\nOPENAI_BASE_PATH: openai/v1/chat/completions\n"


def test_openai_existing_lines_replaced_in_place(home):
    old = "GOOSE_PROVIDER: openai\nOPENAI_HOST: https://api.openai.com   # mine\nOPENAI_BASE_PATH: v1/chat/completions\n" + EXT
    r, new = run(home, old)
    assert new == ("GOOSE_PROVIDER: openai\nOPENAI_HOST: http://127.0.0.1:8797   # mine\n"
                   "OPENAI_BASE_PATH: openai/v1/chat/completions\n" + EXT)


def test_openai_compatible_host_with_custom_path(home):
    c = ctx(home)
    (home / ".config" / "goose" / "config.yaml").write_text(
        'GOOSE_PROVIDER: openai\nOPENAI_HOST: "https://api.deepseek.com"\nOPENAI_BASE_PATH: chat/completions\n')
    r = mod.Goose().inspect(c)
    assert r.edits[0].new.decode().endswith('OPENAI_HOST: "http://127.0.0.1:8797"\nOPENAI_BASE_PATH: u/api-deepseek-com/chat/completions\n')
    assert c.new_upstreams == {"api-deepseek-com": "https://api.deepseek.com"}


def test_openai_base_url_in_config_wins_and_is_rewritten(home):
    old = "GOOSE_PROVIDER: openai\nOPENAI_BASE_URL: https://api.openai.com/v1\n"
    r, new = run(home, old)
    assert new == "GOOSE_PROVIDER: openai\nOPENAI_BASE_URL: http://127.0.0.1:8797/openai/v1\n"


def test_guarded_local_and_non_chat_path(home):
    r, _ = run(home, "GOOSE_PROVIDER: openai\nOPENAI_HOST: http://127.0.0.1:8797\nOPENAI_BASE_PATH: openai/v1/chat/completions\n")
    assert r.state == core.GUARDED and not r.edits
    r, _ = run(home, "GOOSE_PROVIDER: openai\nOPENAI_HOST: http://localhost:1234\n")
    assert r.state == core.LOCAL
    r, _ = run(home, "GOOSE_PROVIDER: openai\nOPENAI_BASE_PATH: v1/responses\n")
    assert r.state == core.MANUAL and not r.edits


def test_anthropic_host(home):
    r, new = run(home, "GOOSE_PROVIDER: anthropic\nGOOSE_MODEL: claude\n")
    assert new == "GOOSE_PROVIDER: anthropic\nGOOSE_MODEL: claude\nANTHROPIC_HOST: http://127.0.0.1:8797/anthropic\n"
    r, new = run(home, "GOOSE_PROVIDER: anthropic\nANTHROPIC_HOST: https://api.anthropic.com\n")
    assert new == "GOOSE_PROVIDER: anthropic\nANTHROPIC_HOST: http://127.0.0.1:8797/anthropic\n"
    r, _ = run(home, "GOOSE_PROVIDER: anthropic\nANTHROPIC_HOST: http://127.0.0.1:8797/anthropic\n")
    assert r.state == core.GUARDED


def test_ollama_local_other_providers_and_missing_config_manual(home):
    assert run(home, "GOOSE_PROVIDER: ollama\n")[0].state == core.LOCAL
    r, _ = run(home, "GOOSE_PROVIDER: databricks\n")
    assert r.state == core.MANUAL and not r.edits
    (home / ".config" / "goose" / "config.yaml").unlink()
    r = mod.Goose().inspect(ctx(home))
    assert r.state == core.MANUAL and "goose configure" in r.detail


def test_commented_or_multiline_values(home):
    old = "GOOSE_PROVIDER: openai\n# OPENAI_HOST: https://example.com\n"
    r, new = run(home, old)
    assert new.startswith(old) and new.endswith("OPENAI_HOST: http://127.0.0.1:8797\nOPENAI_BASE_PATH: openai/v1/chat/completions\n")
    r, _ = run(home, "GOOSE_PROVIDER: openai\nOPENAI_HOST: |\n  x\n")
    assert r.state == core.MANUAL


def test_config_paths_per_os_and_path_root(home, tmp_path):
    g = mod.Goose()
    assert g.path(ctx(home)) == str(home / ".config" / "goose" / "config.yaml")
    assert g.path(ctx(home, XDG_CONFIG_HOME="/x/cfg")) == "/x/cfg/goose/config.yaml"
    win = ctx(home, system="windows", APPDATA="C:/Users/u/AppData/Roaming")
    assert g.path(win).replace("\\", "/") == "C:/Users/u/AppData/Roaming/Block/goose/config/config.yaml"
    assert g.path(ctx(home, GOOSE_PATH_ROOT="/abs/root")) == "/abs/root/config/config.yaml"
    assert g.path(ctx(home, GOOSE_PATH_ROOT="relative")) == str(home / ".config" / "goose" / "config.yaml")


def test_detect(home):
    assert mod.Goose().detect(ctx(home))  # config dir exists
    (home / ".config" / "goose").rmdir()
    assert not mod.Goose().detect(ctx(home))
