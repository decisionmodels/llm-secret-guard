"""GitHub Copilot CLI adapter: BYOK variable in shell start-up files, providers.json baseUrl, hosted -> cannot."""
import json

import pytest

from llm_secret_guard import proxy
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import copilot_cli as mod

KEY = "sk-test-keepme-0123456789"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setattr(proxy, "CONF_DIR", str(h / ".config" / "llm-secret-guard"))
    return h


def ctx(home, port=8797, system="linux", **env):
    return core.Ctx(home=str(home), port=port, system=system, wsl=False, env={"HOME": str(home), "PATH": "/nonexistent", **env}, upstreams={})


RC = ('alias ll="ls -la"\n# BYOK\nexport COPILOT_PROVIDER_BASE_URL="https://api.openai.com/v1"\n'
      'export COPILOT_PROVIDER_API_KEY="$OPENAI_API_KEY"\nexport COPILOT_MODEL=gpt-4.1-mini\nHISTSIZE=5000\n')


def test_without_byok_cannot(home):
    r = mod.CopilotCLI().inspect(ctx(home))
    assert r.state == core.CANNOT and "GitHub's servers" in r.detail and not r.edits


def test_bashrc_block_inserted_after_the_users_line(home):
    (home / ".bashrc").write_text(RC)
    r = mod.CopilotCLI().inspect(ctx(home))
    assert r.state == core.CHANGE and r.edits[0].path == str(home / ".bashrc")
    new = r.edits[0].new.decode()
    assert new == RC.replace('v1"\nexport COPILOT_PROVIDER_API_KEY',
                             'v1"\n# >>> llm-secret-guard >>>\nexport COPILOT_PROVIDER_BASE_URL="http://127.0.0.1:8797/openai/v1"\n'
                             '# <<< llm-secret-guard <<<\nexport COPILOT_PROVIDER_API_KEY')
    assert 'export COPILOT_PROVIDER_BASE_URL="https://api.openai.com/v1"\n' in new  # the user's line stays


def test_rerun_is_guarded_and_port_change_rewrites_block(home):
    (home / ".bashrc").write_text(RC)
    new = mod.CopilotCLI().inspect(ctx(home, port=8787)).edits[0].new
    (home / ".bashrc").write_bytes(new)
    r = mod.CopilotCLI().inspect(ctx(home, port=8787))
    assert r.state == core.GUARDED and not r.edits
    r2 = mod.CopilotCLI().inspect(ctx(home, port=8797))
    assert r2.state == core.CHANGE
    t = r2.edits[0].new.decode()
    assert t.count("llm-secret-guard >>>") == 1 and "8797/openai/v1" in t and "8787" not in t


def test_unquoted_value_indent_anthropic_route_and_trailing_comment(home):
    (home / ".zshrc").write_text("if true; then\n  export COPILOT_PROVIDER_BASE_URL=https://api.anthropic.com # claude\nfi\n")
    r = mod.CopilotCLI().inspect(ctx(home))
    assert '  export COPILOT_PROVIDER_BASE_URL="http://127.0.0.1:8797/anthropic"\n' in r.edits[0].new.decode()


def test_fish_syntax(home):
    f = home / ".config" / "fish" / "config.fish"
    f.parent.mkdir(parents=True)
    f.write_text("set -gx COPILOT_PROVIDER_BASE_URL https://api.openai.com/v1\n")
    r = mod.CopilotCLI().inspect(ctx(home))
    assert 'set -gx COPILOT_PROVIDER_BASE_URL "http://127.0.0.1:8797/openai/v1"' in r.edits[0].new.decode()


def test_commented_out_line_is_ignored(home):
    (home / ".bashrc").write_text('# export COPILOT_PROVIDER_BASE_URL="https://api.openai.com/v1"\n')
    assert mod.CopilotCLI().inspect(ctx(home)).state == core.CANNOT


def test_value_with_variable_expansion_is_manual(home):
    (home / ".bashrc").write_text('export COPILOT_PROVIDER_BASE_URL="$MY_GATEWAY/v1"\n')
    r = mod.CopilotCLI().inspect(ctx(home))
    assert r.state == core.MANUAL and "COPILOT_PROVIDER_BASE_URL" in mod.CopilotCLI().manual_hint(ctx(home))


def test_local_provider(home):
    (home / ".bashrc").write_text('export COPILOT_PROVIDER_BASE_URL=http://localhost:11434/v1\n')
    assert mod.CopilotCLI().inspect(ctx(home)).state == core.LOCAL


def test_env_only_is_manual_or_guarded(home):
    assert mod.CopilotCLI().inspect(ctx(home, COPILOT_PROVIDER_BASE_URL="https://api.openai.com/v1")).state == core.MANUAL
    assert mod.CopilotCLI().inspect(ctx(home, COPILOT_PROVIDER_BASE_URL="http://127.0.0.1:8797/openai/v1")).state == core.GUARDED


def test_providers_json_baseurl_rewritten_key_untouched(home):
    p = home / ".copilot" / "providers.json"
    p.parent.mkdir()
    d = {"providers": [{"name": "o", "type": "openai", "baseUrl": "https://api.openai.com/v1", "apiKey": KEY},
                       {"name": "l", "type": "openai", "baseUrl": "http://localhost:11434/v1"}],
         "models": [{"id": "gpt-4.1-mini", "provider": "o"}]}
    p.write_text(json.dumps(d, indent=2))
    r = mod.CopilotCLI().inspect(ctx(home))
    assert r.state == core.CHANGE and r.edits[0].path == str(p)
    out = json.loads(r.edits[0].new)
    assert out["providers"][0]["baseUrl"] == "http://127.0.0.1:8797/openai/v1" and out["providers"][0]["apiKey"] == KEY
    assert out["providers"][1] == d["providers"][1] and out["models"] == d["models"]
    p.write_bytes(r.edits[0].new)
    assert mod.CopilotCLI().inspect(ctx(home)).state == core.GUARDED


def test_providers_json_with_comments_or_query_is_manual(home):
    p = home / ".copilot" / "providers.json"
    p.parent.mkdir()
    p.write_text('{ // c\n "providers": []}')
    assert mod.CopilotCLI().inspect(ctx(home)).state == core.MANUAL
    p.write_text(json.dumps({"providers": [{"name": "a", "baseUrl": "https://x.example/v1?api-version=1"}]}))
    assert mod.CopilotCLI().inspect(ctx(home)).state == core.MANUAL


def test_copilot_home_and_providers_config_env(home, tmp_path):
    other = tmp_path / "cp"
    other.mkdir()
    (other / "providers.json").write_text(json.dumps({"providers": [{"name": "a", "baseUrl": "https://api.openai.com/v1"}]}))
    r = mod.CopilotCLI().inspect(ctx(home, COPILOT_HOME=str(other)))
    assert r.edits[0].path == str(other / "providers.json")


def test_both_rc_and_providers_json_are_edited(home):
    (home / ".bashrc").write_text(RC)
    p = home / ".copilot" / "providers.json"
    p.parent.mkdir()
    p.write_text(json.dumps({"providers": [{"name": "a", "baseUrl": "https://api.openai.com/v1"}]}))
    r = mod.CopilotCLI().inspect(ctx(home))
    assert sorted(e.path for e in r.edits) == sorted([str(p), str(home / ".bashrc")])


def test_powershell_profile_on_windows(home):
    f = home / "Documents" / "PowerShell" / "Microsoft.PowerShell_profile.ps1"
    f.parent.mkdir(parents=True)
    f.write_text('$env:COPILOT_PROVIDER_BASE_URL = "https://api.openai.com/v1"\r\n')
    r = mod.CopilotCLI().inspect(ctx(home, system="windows"))
    assert '$env:COPILOT_PROVIDER_BASE_URL = "http://127.0.0.1:8797/openai/v1"' in r.edits[0].new.decode()
    assert "\r\n# >>> llm-secret-guard >>>\r\n" in r.edits[0].new.decode()


def test_detect(home):
    assert not mod.CopilotCLI().detect(ctx(home))
    (home / ".copilot").mkdir()
    assert mod.CopilotCLI().detect(ctx(home))
