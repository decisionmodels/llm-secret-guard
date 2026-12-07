"""Gemini CLI adapter: GOOGLE_GEMINI_BASE_URL in ~/.gemini/.env, auth type read from settings.json."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import gemini_cli as mod


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / ".gemini").mkdir(parents=True)
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8797, **env):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "/nonexistent", **env}, upstreams={})


def auth(home, typ):
    (home / ".gemini" / "settings.json").write_text(json.dumps({"security": {"auth": {"selectedType": typ}}}))


def test_api_key_mode_writes_managed_block_keeping_other_lines(home):
    auth(home, "gemini-api-key")
    env = home / ".gemini" / ".env"
    env.write_text("# mine\nFOO=bar\nGEMINI_API_KEY=keep-me\n")
    r = mod.GeminiCLI().inspect(ctx(home))
    assert r.state == core.CHANGE and r.edits[0].path == str(env)
    new = r.edits[0].new.decode()
    assert new.startswith("# mine\nFOO=bar\nGEMINI_API_KEY=keep-me\n")  # key line byte-identical
    assert "GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8797/gemini\n" in new and core.has_block(new)


def test_missing_env_file_is_created_and_settings_untouched(home):
    auth(home, "gemini-api-key")
    before = (home / ".gemini" / "settings.json").read_bytes()
    r = mod.GeminiCLI().inspect(ctx(home))
    assert r.state == core.CHANGE and [e.path for e in r.edits] == [str(home / ".gemini" / ".env")]
    assert (home / ".gemini" / "settings.json").read_bytes() == before


def test_already_guarded_no_edit_and_rerun_idempotent(home):
    auth(home, "gemini-api-key")
    r = mod.GeminiCLI().inspect(ctx(home))
    (home / ".gemini" / ".env").write_bytes(r.edits[0].new)
    r2 = mod.GeminiCLI().inspect(ctx(home))
    assert r2.state == core.GUARDED and not r2.edits


def test_port_change_rewrites_our_block(home):
    auth(home, "gemini-api-key")
    r = mod.GeminiCLI().inspect(ctx(home, port=8787))
    (home / ".gemini" / ".env").write_bytes(r.edits[0].new)
    r2 = mod.GeminiCLI().inspect(ctx(home, port=8797))
    assert r2.state == core.CHANGE and r2.edits[0].new.decode().count("GOOGLE_GEMINI_BASE_URL") == 1
    assert "8797/gemini" in r2.edits[0].new.decode()


def test_existing_custom_https_base_is_mapped(home):
    auth(home, "gemini-api-key")
    (home / ".gemini" / ".env").write_text('export GOOGLE_GEMINI_BASE_URL="https://gw.example.com/g"\n')
    c = ctx(home)
    r = mod.GeminiCLI().inspect(c)
    assert "http://127.0.0.1:8797/u/gw-example-com/g" in r.edits[0].new.decode()


@pytest.mark.parametrize("typ", ["oauth-personal", "vertex-ai", "cloud-shell", "compute-default-credentials"])
def test_login_modes_cannot(home, typ):
    auth(home, typ)
    r = mod.GeminiCLI().inspect(ctx(home))
    assert r.state == core.CANNOT and not r.edits and typ in r.detail


def test_no_auth_type_without_key_cannot_but_with_key_changes(home):
    assert mod.GeminiCLI().inspect(ctx(home)).state == core.CANNOT
    assert mod.GeminiCLI().inspect(ctx(home, GEMINI_API_KEY="x")).state == core.CHANGE
    (home / ".gemini" / ".env").write_text("GEMINI_API_KEY=abc\n")
    assert mod.GeminiCLI().inspect(ctx(home)).state == core.CHANGE


def test_settings_with_comments_is_manual(home):
    (home / ".gemini" / "settings.json").write_text('{\n // hi\n "security": {}\n}\n')
    r = mod.GeminiCLI().inspect(ctx(home))
    assert r.state == core.MANUAL and "GOOGLE_GEMINI_BASE_URL" in mod.GeminiCLI().manual_hint(ctx(home))


def test_gemini_cli_home_is_honoured(home, tmp_path):
    other = tmp_path / "other"
    (other / ".gemini").mkdir(parents=True)
    (other / ".gemini" / "settings.json").write_text('{"security":{"auth":{"selectedType":"gemini-api-key"}}}')
    r = mod.GeminiCLI().inspect(ctx(home, GEMINI_CLI_HOME=str(other)))
    assert r.edits[0].path == str(other / ".gemini" / ".env")


def test_detect(home):
    assert mod.GeminiCLI().detect(ctx(home))  # ~/.gemini exists
    (home / ".gemini").rmdir()
    assert not mod.GeminiCLI().detect(ctx(home))
