"""Aider adapter: ~/.aider.conf.yml line edits."""
import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import aider


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8797, **env):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), **env}, upstreams={})


def run(home, content=None, **env):
    p = home / ".aider.conf.yml"
    if content is not None:
        p.write_bytes(content.encode())
    r = aider.Aider().inspect(ctx(home, **env))
    return r, (r.edits[0].new.decode() if r.edits else None)


def test_missing_file_appends_openai_line(home):
    r, new = run(home)
    assert r.state == core.CHANGE and new == "openai-api-base: http://127.0.0.1:8797/openai/v1\n"
    assert r.edits[0].path == str(home / ".aider.conf.yml")


def test_append_keeps_everything_else_byte_for_byte(home):
    old = "# my config\nmodel: openai/gpt-4.1-mini   # fast\r\ndark-mode: true"  # CRLF line and no final newline
    r, new = run(home, old)
    assert r.state == core.CHANGE
    assert new == old + "\r\nopenai-api-base: http://127.0.0.1:8797/openai/v1\r\n"  # file uses CRLF: so do the new lines


def test_existing_line_is_replaced_in_place_via_to_guard(home):
    old = "model: x\nopenai-api-base: https://api.openai.com/v1  # mine\nauto-commits: false\n"
    r, new = run(home, old)
    assert new == "model: x\nopenai-api-base: http://127.0.0.1:8797/openai/v1  # mine\nauto-commits: false\n"


def test_quoted_value_keeps_quotes_and_custom_upstream_is_mapped(home):
    c = ctx(home)
    (home / ".aider.conf.yml").write_text('openai-api-base: "https://api.deepseek.com/v1"\n')
    r = aider.Aider().inspect(c)
    assert r.edits[0].new.decode() == 'openai-api-base: "http://127.0.0.1:8797/u/api-deepseek-com/v1"\n'
    assert c.new_upstreams == {"api-deepseek-com": "https://api.deepseek.com"}


def test_already_guarded_no_edit(home):
    r, new = run(home, "openai-api-base: http://127.0.0.1:8797/openai/v1\n")
    assert r.state == core.GUARDED and not r.edits


def test_local_model_server(home):
    r, _ = run(home, "openai-api-base: http://localhost:11434/v1\n")
    assert r.state == core.LOCAL and not r.edits


def test_shell_openai_api_base_is_mapped_when_file_has_none(home):
    r, new = run(home, "model: x\n", OPENAI_API_BASE="https://openrouter.ai/api/v1")
    assert new.endswith("openai-api-base: http://127.0.0.1:8797/openrouter/v1\n")


def test_commented_key_is_not_a_setting(home):
    old = "#openai-api-base: https://example.com\n"
    r, new = run(home, old)
    assert new == old + "openai-api-base: http://127.0.0.1:8797/openai/v1\n"


def test_block_scalar_value_is_manual(home):
    r, _ = run(home, "openai-api-base: |\n  x\n")
    assert r.state == core.MANUAL and not r.edits


def test_plain_http_remote_is_manual(home):
    r, _ = run(home, "openai-api-base: http://example.com/v1\n")
    assert r.state == core.MANUAL and "openai-api-base" in aider.Aider().manual_hint(ctx(home))


def test_anthropic_models_add_set_env(home):
    r, new = run(home, "model: anthropic/claude-3-5-haiku-20241022\nanthropic-api-key: sk-ant-keep\n")
    assert new == ("model: anthropic/claude-3-5-haiku-20241022\nanthropic-api-key: sk-ant-keep\n"
                   "openai-api-base: http://127.0.0.1:8797/openai/v1\n"
                   "set-env:\n  - ANTHROPIC_API_BASE=http://127.0.0.1:8797/anthropic\n")
    assert "sk-ant-keep" in new  # key untouched


def test_anthropic_existing_set_env_list_is_extended_or_rewritten(home):
    r, new = run(home, "model: sonnet\nset-env:\n  - FOO=1\n")
    assert new == ("model: sonnet\nset-env:\n  - ANTHROPIC_API_BASE=http://127.0.0.1:8797/anthropic\n  - FOO=1\n"
                   "openai-api-base: http://127.0.0.1:8797/openai/v1\n")
    r2, new2 = run(home, "model: sonnet\nopenai-api-base: http://127.0.0.1:8797/openai/v1\nset-env:\n  - ANTHROPIC_API_BASE=https://api.anthropic.com\n")
    assert new2.endswith("  - ANTHROPIC_API_BASE=http://127.0.0.1:8797/anthropic\n") and r2.state == core.CHANGE


def test_no_anthropic_signal_no_set_env(home):
    r, new = run(home, "model: openai/gpt-4.1-mini\n")
    assert "set-env" not in new


def test_second_run_after_apply_is_guarded(home):
    r, new = run(home, "model: anthropic/claude-3-5-haiku-20241022\n")
    r2, _ = run(home, new)
    assert r2.state == core.GUARDED and not r2.edits


def test_detect(home):
    a = aider.Aider()
    assert not a.detect(ctx(home, PATH=str(home)))
    (home / ".aider.conf.yml").write_text("x: 1\n")
    assert a.detect(ctx(home, PATH=str(home)))
