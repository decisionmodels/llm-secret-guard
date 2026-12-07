"""Continue adapter: line-exact YAML edits, JSON edits, MANUAL for anything we cannot edit safely."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import continue_dev as mod

A = mod.Continue()
G = "http://127.0.0.1:8797"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".continue").mkdir(parents=True)
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8797, **env):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "/nonexistent", **env}, upstreams={})


def put(home, text, name="config.yaml"):
    f = home / ".continue" / name
    f.write_bytes(text.encode() if isinstance(text, str) else text)
    return f


def new_text(r):
    return r.edits[0].new.decode()


BASIC = """name: Local Assistant
version: 1.0.0
schema: v1
models:
  - name: GPT-4.1 mini
    provider: openai
    model: gpt-4.1-mini
    apiKey: ${{ secrets.OPENAI_API_KEY }}
    roles:
      - chat
      - edit
context:
  - provider: code
  - provider: docs
"""


def test_detect(home, tmp_path):
    assert A.detect(ctx(home))
    assert not A.detect(ctx(tmp_path / "other"))
    assert A.detect(ctx(tmp_path / "other", CONTINUE_GLOBAL_DIR=str(home / ".continue")))


def test_inserts_apibase_after_provider_line_only(home):
    put(home, BASIC)
    r = A.inspect(ctx(home))
    assert r.state == core.CHANGE
    exp = BASIC.replace("    provider: openai\n", f"    provider: openai\n    apiBase: {G}/openai/v1/\n")
    assert new_text(r) == exp
    # the context providers (also `provider:`) are untouched
    assert new_text(r).count("apiBase") == 1


def test_secret_reference_stays_byte_identical(home):
    put(home, BASIC)
    assert "apiKey: ${{ secrets.OPENAI_API_KEY }}\n" in new_text(A.inspect(ctx(home)))


def test_replace_existing_keeps_quotes_comment_and_slash(home):
    put(home, "models:\n  - name: a\n    provider: openai\n    apiBase: \"https://api.openai.com/v1\"  # direct\n    model: x\n")
    r = A.inspect(ctx(home))
    assert new_text(r) == f'models:\n  - name: a\n    provider: openai\n    apiBase: "{G}/openai/v1"  # direct\n    model: x\n'


def test_dash_line_provider_and_nested_apibase_ignored(home):
    put(home, "models:\n- provider: anthropic\n  model: claude\n  defaultCompletionOptions:\n    apiBase: deeper\n")
    r = A.inspect(ctx(home))
    assert new_text(r) == f"models:\n- provider: anthropic\n  apiBase: {G}/anthropic/v1/\n  model: claude\n  defaultCompletionOptions:\n    apiBase: deeper\n"


def test_several_models_and_providers(home):
    put(home, """models:
  # main
  - name: a
    provider: openai
    model: m

  - name: b
    provider: openrouter
    model: x/y
  - name: c
    provider: gemini
    model: g
  - name: d
    provider: ollama
    model: llama
""")
    r = A.inspect(ctx(home))
    t = new_text(r)
    assert f"apiBase: {G}/openai/v1/" in t and f"apiBase: {G}/openrouter/v1/" in t and f"apiBase: {G}/gemini/v1beta/" in t
    assert t.count("apiBase") == 3
    assert t.startswith("models:\n  # main\n  - name: a\n    provider: openai\n    apiBase")


def test_custom_https_provider_registers_upstream(home):
    put(home, "models:\n  - name: a\n    provider: openai\n    apiBase: https://api.deepseek.com/v1/\n    model: m\n")
    c = ctx(home)
    r = A.inspect(c)
    assert f"apiBase: {G}/u/api-deepseek-com/v1/" in new_text(r) and c.new_upstreams


def test_already_guarded_no_edit(home):
    put(home, f"models:\n  - name: a\n    provider: openai\n    apiBase: {G}/openai/v1/\n")
    r = A.inspect(ctx(home))
    assert r.state == core.GUARDED and not r.edits


def test_local_models(home):
    put(home, "models:\n  - name: a\n    provider: ollama\n    model: l\n  - name: b\n    provider: openai\n    apiBase: http://localhost:1234/v1\n")
    assert A.inspect(ctx(home)).state == core.LOCAL


def test_mixed_guarded_and_local_is_guarded(home):
    put(home, f"models:\n  - name: a\n    provider: ollama\n    model: l\n  - name: b\n    provider: openai\n    apiBase: {G}/openai/v1/\n")
    assert A.inspect(ctx(home)).state == core.GUARDED


def test_unknown_provider_is_reported_not_silently_guarded(home):
    put(home, "models:\n  - name: a\n    provider: openai\n    model: m\n  - name: hub\n    provider: continue-proxy\n    model: x\n")
    c = ctx(home)
    r = A.inspect(c)
    assert r.state == core.CHANGE and "hub" in r.detail and new_text(r).count("apiBase") == 1
    core.apply(r.edits)
    again = A.inspect(c)   # after setup the leftover model keeps the agent from claiming "guarded"
    assert again.state == core.MANUAL and "hub" in again.detail


def test_hub_uses_item_is_uncovered(home):
    put(home, "models:\n  - uses: anthropic/claude-4-sonnet\n    with:\n      ANTHROPIC_API_KEY: ${{ secrets.K }}\n")
    r = A.inspect(ctx(home))
    assert r.state == core.MANUAL and not r.edits


@pytest.mark.parametrize("text", [
    "models: [{name: a, provider: openai}]\n",
    "models:\n  - {name: a, provider: openai}\n",
    "base: &b\n  provider: openai\nmodels:\n  - <<: *b\n    name: a\n",
    "models:\n  - &m\n    name: a\n    provider: openai\n",
    "models:\n  - name: a\n    provider: openai\n    apiBase: ${{ inputs.BASE }}\n",
    "models:\n\t- name: a\n\t  provider: openai\n",
    "models:\n  - name: a\n    provider: openai\n---\nmodels:\n  - name: b\n",
    "name: x\n",
    "models:\n  - name: a\n    provider: openai\n    apiBase: [x]\n",
])
def test_complex_yaml_is_manual(home, text):
    put(home, text)
    with pytest.raises(core.ConfigError):
        A.inspect(ctx(home))


def test_crlf_and_no_trailing_newline_preserved(home):
    put(home, "models:\r\n  - name: a\r\n    provider: openai")
    r = A.inspect(ctx(home))
    assert new_text(r) == f"models:\r\n  - name: a\r\n    provider: openai\r\n    apiBase: {G}/openai/v1/"


def test_comment_lines_between_keys_stay(home):
    put(home, "models:\n  - name: a   # my model\n    # note\n    provider: openai # p\n    model: m\n")
    t = new_text(A.inspect(ctx(home)))
    assert t == f"models:\n  - name: a   # my model\n    # note\n    provider: openai # p\n    apiBase: {G}/openai/v1/\n    model: m\n"


def test_block_scalar_containing_apibase_text_is_ignored(home):
    put(home, "models:\n  - name: a\n    provider: openai\n    systemMessage: |\n      apiBase: nothing\n      provider: x\n")
    t = new_text(A.inspect(ctx(home)))
    assert t.count("apiBase") == 2 and f"provider: openai\n    apiBase: {G}" in t


def test_yaml_result_parses_and_matches_semantically(home):
    yaml = pytest.importorskip("yaml")
    put(home, BASIC)
    t = new_text(A.inspect(ctx(home)))
    d0, d1 = yaml.safe_load(BASIC), yaml.safe_load(t)
    d1["models"][0].pop("apiBase")
    assert d0 == d1


def test_json_config(home):
    put(home, json.dumps({"models": [{"title": "g", "provider": "openai", "model": "gpt", "apiKey": "sk-x"}, {"title": "o", "provider": "ollama"}],
                          "tabAutocompleteModel": {"title": "t", "provider": "anthropic", "model": "h"}}, indent=4), "config.json")
    r = A.inspect(ctx(home))
    assert r.state == core.CHANGE
    d = json.loads(r.edits[0].new)
    assert d["models"][0]["apiBase"] == f"{G}/openai/v1/" and d["models"][0]["apiKey"] == "sk-x" and "apiBase" not in d["models"][1]
    assert d["tabAutocompleteModel"]["apiBase"] == f"{G}/anthropic/v1/"
    assert b'\n    "models"' in r.edits[0].new


def test_json_with_comments_manual(home):
    put(home, '{ // x\n"models": []}', "config.json")
    with pytest.raises(core.ConfigError):
        A.inspect(ctx(home))


def test_yaml_wins_over_json(home):
    put(home, json.dumps({"models": [{"provider": "openai"}]}), "config.json")
    put(home, BASIC)
    assert A.inspect(ctx(home)).edits[0].path.endswith("config.yaml")


def test_no_config_is_manual(home):
    r = A.inspect(ctx(home))
    assert r.state == core.MANUAL and "apiBase" in r.manual


def test_apply_undo_byte_exact(home):
    f = put(home, BASIC)
    core.apply(A.inspect(ctx(home)).edits)
    assert A.inspect(ctx(home)).state == core.GUARDED
    core.undo(log=lambda s: None)
    assert f.read_bytes() == BASIC.encode()
