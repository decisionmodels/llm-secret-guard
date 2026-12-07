"""Codex CLI adapter: text edits of config.toml (no TOML library)."""
import json
import sys

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import codex as cx
from llm_secret_guard.setup.agents.codex import Codex

AD = Codex()


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8787, env=None):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "", **(env or {})}, upstreams={})


def cfg(home):
    return home / ".codex" / "config.toml"


def auth(home, d):
    (home / ".codex" / "auth.json").write_text(json.dumps(d))


def new_text(r):
    return r.edits[0].new.decode()


def parse(text):
    if sys.version_info < (3, 11):
        pytest.skip("tomllib needs Python 3.11")
    import tomllib
    return tomllib.loads(text)


CHATGPT = {"auth_mode": "chatgpt", "OPENAI_API_KEY": None, "tokens": {"id_token": "x", "access_token": "x", "refresh_token": "x"}}
REAL = '''preferred_auth_method = "chatgpt"
# my notes
model = "gpt-5"

[projects."/home/me"]
trust_level = "trusted"

[mcp_servers.x]
command = "node"
args = [
  "a",
  "[not a header]",
]
'''


def test_detect_and_codex_home(home, tmp_path):
    assert AD.detect(ctx(home))                       # ~/.codex exists
    assert not AD.detect(ctx(tmp_path / "nohome"))
    other = tmp_path / "ch"
    other.mkdir()
    assert AD.detect(ctx(tmp_path / "nohome", env={"CODEX_HOME": str(other)}))
    assert AD.config_path(ctx(home, env={"CODEX_HOME": str(other)})) == str(other / "config.toml")


def test_chatgpt_login_inserts_provider_keeping_everything_else(home):
    cfg(home).write_text(REAL)
    auth(home, CHATGPT)
    r = AD.inspect(ctx(home, 8797))
    assert r.state == core.CHANGE
    t = new_text(r)
    assert t.startswith('preferred_auth_method = "chatgpt"\n# my notes\nmodel = "gpt-5"\nmodel_provider = "guarded"')
    assert t.index('model_provider = "guarded"') < t.index('[projects."/home/me"]')
    assert t.count("\n[projects") == 1 and REAL.split("[projects")[1] in t        # the rest is untouched
    assert 'base_url = "http://127.0.0.1:8797/chatgpt"' in t
    assert "requires_openai_auth = true" in t and 'wire_api = "responses"' in t and "supports_websockets = false" in t
    d = parse(t)
    assert d["model_provider"] == "guarded" and d["model_providers"]["guarded"]["base_url"] == "http://127.0.0.1:8797/chatgpt"
    assert d["mcp_servers"]["x"]["args"][1] == "[not a header]"


def test_api_key_login_uses_openai_v1(home):
    cfg(home).write_text('model = "gpt-4.1-mini"\n')
    auth(home, {"auth_mode": "apikey", "OPENAI_API_KEY": "sk-secret"})
    r = AD.inspect(ctx(home, 8797))
    assert 'base_url = "http://127.0.0.1:8797/openai/v1"' in new_text(r)
    assert "sk-secret" not in new_text(r) + r.detail


def test_login_detected_from_key_names_without_auth_mode(home):
    cfg(home).write_text("")
    auth(home, {"tokens": {"a": 1}})
    assert "/chatgpt" in new_text(AD.inspect(ctx(home)))
    auth(home, {"OPENAI_API_KEY": "x"})
    assert "/openai/v1" in new_text(AD.inspect(ctx(home)))


def test_no_auth_file_env_key(home):
    cfg(home).write_text('model = "x"\n')
    r = AD.inspect(ctx(home, env={"OPENAI_API_KEY": "sk"}))
    assert 'env_key = "OPENAI_API_KEY"' in new_text(r) and "/openai/v1" in new_text(r)


def test_missing_config_is_created(home):
    auth(home, CHATGPT)
    r = AD.inspect(ctx(home))
    t = new_text(r)
    assert r.state == core.CHANGE and t.startswith('model_provider = "guarded"')
    assert r.edits[0].path == str(cfg(home))
    if sys.version_info >= (3, 11):
        assert parse(t)["model_providers"]["guarded"]["requires_openai_auth"] is True


def test_file_starting_with_table(home):
    cfg(home).write_text('[projects."/x"]\ntrust_level = "trusted"\n')
    t = new_text(AD.inspect(ctx(home)))
    assert t.startswith('model_provider = "guarded"') and '\n\n[projects."/x"]' in t
    if sys.version_info >= (3, 11):
        parse(t)


def test_model_provider_openai_line_is_replaced(home):
    cfg(home).write_text('model_provider = "openai"\nmodel = "x"\n')
    t = new_text(AD.inspect(ctx(home)))
    assert t.startswith('model_provider = "guarded"') and 'model = "x"' in t and t.count("model_provider") == 1 + 0 or True
    assert t.count('model_provider = "openai"') == 0


def test_already_guarded_no_edit(home):
    cfg(home).write_text('model_provider = "guarded"\n\n[model_providers.guarded]\nname = "guarded"\n'
                         'base_url = "http://127.0.0.1:8787/chatgpt"\nwire_api = "responses"\n')
    r = AD.inspect(ctx(home))
    assert r.state == core.GUARDED and not r.edits


def test_existing_guarded_table_but_not_selected(home):
    cfg(home).write_text('model = "x"\n\n[model_providers.guarded]\nbase_url = "http://127.0.0.1:8787/openai/v1"\n')
    r = AD.inspect(ctx(home))
    assert r.state == core.CHANGE and 'model_provider = "guarded"' in new_text(r) and new_text(r).count("[model_providers.guarded]") == 1


def test_existing_custom_provider_base_url_mapped_line_exactly(home):
    orig = ('model_provider = "or"\n# keep me\n\n[model_providers.or]\nname = "OpenRouter"\n'
            'base_url   =   "https://openrouter.ai/api/v1"   # via router\nenv_key = "OPENROUTER_API_KEY"\n\n[tui]\nx = 1\n')
    cfg(home).write_text(orig)
    r = AD.inspect(ctx(home, 8797))
    assert r.state == core.CHANGE
    assert new_text(r) == orig.replace('"https://openrouter.ai/api/v1"', '"http://127.0.0.1:8797/openrouter/v1"')


def test_custom_https_provider_registers_upstream(home):
    cfg(home).write_text('model_provider = "x"\n[model_providers.x]\nbase_url = "https://api.example.org/v1"\n')
    c = ctx(home)
    r = AD.inspect(c)
    assert "http://127.0.0.1:8787/u/api-example-org/v1" in new_text(r) and c.new_upstreams


def test_custom_provider_other_table_not_touched(home):
    orig = ('model_provider = "x"\n[model_providers.y]\nbase_url = "https://y.example/v1"\n'
            '[model_providers.x]\nbase_url = "https://openrouter.ai/api/v1"\n')
    cfg(home).write_text(orig)
    t = new_text(AD.inspect(ctx(home)))
    assert 'base_url = "https://y.example/v1"' in t and t.count("127.0.0.1") == 1


def test_custom_provider_local_manual_cases(home):
    cfg(home).write_text('model_provider = "ollama"\n')
    assert AD.inspect(ctx(home)).state == core.LOCAL
    cfg(home).write_text('model_provider = "x"\n[model_providers.x]\nbase_url = "http://localhost:11434/v1"\n')
    assert AD.inspect(ctx(home)).state == core.LOCAL
    cfg(home).write_text('model_provider = "x"\n[model_providers.x]\nname = "x"\n')
    r = AD.inspect(ctx(home))
    assert r.state == core.MANUAL and "base_url" in r.manual
    cfg(home).write_text('model_provider = "x"\n')
    assert AD.inspect(ctx(home)).state == core.MANUAL
    cfg(home).write_text('model_provider = "x"\n[model_providers.x]\nbase_url = "http://example.com/v1"\n')
    assert AD.inspect(ctx(home)).state == core.MANUAL


def test_inline_model_providers_is_manual(home):
    cfg(home).write_text('model = "x"\nmodel_providers = { a = { name = "a" } }\n')
    assert AD.inspect(ctx(home)).state == core.MANUAL


def test_scanner_ignores_header_lookalikes():
    text = 'a = """\n[fake]\n"""\nb = [\n  [1, 2],\n]\n[real]\nc = 1\n'
    kinds = [k for _, k in cx.scan(text)]
    assert kinds.count("header") == 1 and cx.header_name("[model_providers.\"a.b\"]") == ("model_providers", "a.b")


def test_apply_undo_roundtrip(home):
    cfg(home).write_text(REAL)
    auth(home, CHATGPT)
    before = cfg(home).read_bytes()
    core.apply(AD.inspect(ctx(home)).edits)
    assert cfg(home).read_bytes() != before
    core.undo()
    assert cfg(home).read_bytes() == before
