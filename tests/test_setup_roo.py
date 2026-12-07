"""Roo Code adapter: detection and the manual hint."""
from llm_secret_guard.setup import core
from llm_secret_guard.setup.agents import roo as mod


def ctx(home, port=8797):
    return core.Ctx(home=str(home), port=port, system="linux", wsl=False, env={"HOME": str(home), "PATH": "/nonexistent"}, upstreams={})


def test_detect_in_each_editor(tmp_path):
    a = mod.RooCode()
    assert not a.detect(ctx(tmp_path))
    for root in (".vscode", ".vscode-server", ".cursor", ".windsurf"):
        h = tmp_path / root
        (h / "extensions" / "rooveterinaryinc.roo-cline-3.30.0").mkdir(parents=True)
        assert a.detect(ctx(tmp_path))
        import shutil
        shutil.rmtree(h)
    assert not a.detect(ctx(tmp_path))


def test_other_extensions_do_not_match(tmp_path):
    (tmp_path / ".vscode" / "extensions" / "saoudrizwan.claude-dev-3.0.0").mkdir(parents=True)
    assert not mod.RooCode().detect(ctx(tmp_path))


def test_inspect_is_manual_with_exact_instruction(tmp_path):
    (tmp_path / ".vscode" / "extensions" / "rooveterinaryinc.roo-cline-3.30.0").mkdir(parents=True)
    r = mod.RooCode().inspect(ctx(tmp_path, 8787))
    assert r.state == core.MANUAL and not r.edits
    assert "http://127.0.0.1:8787/openai/v1" in r.manual and "http://127.0.0.1:8787/anthropic" in r.manual
    assert "1 install" in r.detail


def test_inspect_without_extension_still_manual(tmp_path):
    r = mod.RooCode().inspect(ctx(tmp_path))
    assert r.state == core.MANUAL and not r.edits
