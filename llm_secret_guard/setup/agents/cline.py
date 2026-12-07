"""Cline CLI: `baseUrl` in the active provider's block of ~/.cline/data/settings/providers.json.

Cline (v3) keeps one block per provider under "providers"; "lastUsedProvider" names the active one. Its settings
may hold the API key; we round-trip the JSON, so the key value stays byte-identical. The VS Code extension keeps its
settings in VS Code's own state database (not a file), so it is reported as a manual step.
"""
import json
import os

from .. import core
from ..core import CANNOT, CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

# provider id -> the base URL Cline uses when the user did not set one
DEFAULTS = {
    "openai": "https://api.openai.com/v1",
    "openai-native": "https://api.openai.com/v1",
    "openai-compatible": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
}
LOCAL_PROVIDERS = ("ollama", "lmstudio", "llamacpp", "litellm-local")
HOSTED = {
    "cline": "the Cline account provider sends requests through Cline's servers; "
             "pick a provider with your own API key (cline auth -p openai -k KEY) to guard it",
    "openai-codex": "ChatGPT-subscription login of Cline: set up with your own API key instead",
    "claude-code": "Cline drives the Claude Code CLI here: guard that one (Claude Code)",
}


class Cline(Adapter):
    key = "cline"
    name = "Cline"
    tested = "tested"
    binaries = ("cline",)
    config_dirs = (lambda c: c.p(".cline"),)

    def settings_path(self, ctx):
        e = ctx.env
        if (e.get("CLINE_PROVIDER_SETTINGS_PATH") or "").strip():
            return e["CLINE_PROVIDER_SETTINGS_PATH"].strip()
        if (e.get("CLINE_DATA_DIR") or "").strip():
            return os.path.join(e["CLINE_DATA_DIR"].strip(), "settings", "providers.json")
        base = (e.get("CLINE_DIR") or "").strip() or ctx.p(".cline")
        return os.path.join(base, "data", "settings", "providers.json")

    def manual_hint(self, ctx):
        return (f'in {core.tilde(self.settings_path(ctx))}, inside providers.<active provider>.settings add '
                f'"baseUrl": "{ctx.base("openai/v1")}" (for OpenAI; /anthropic, /openrouter/v1 or /gemini/v1beta for the others). '
                f"Cline in VS Code keeps this in VS Code's own state, not a file: open Cline's API provider settings and set "
                f"the Base URL there to the same address")

    @staticmethod
    def _indent(raw):
        for line in raw.decode("utf-8", "replace").splitlines()[1:]:
            stripped = line.lstrip(" \t")
            if stripped and len(stripped) != len(line):
                lead = line[:len(line) - len(stripped)]
                return lead if lead.startswith("\t") else len(lead)
        return 2

    def inspect(self, ctx):
        path = self.settings_path(ctx)
        raw = core.read(path)
        if raw is None or not raw.strip():
            return Result(self.name, MANUAL, detail="no provider is configured yet (run: cline auth)",
                          manual=self.manual_hint(ctx))
        d = core.load_json(path)
        provs = d.get("providers") if isinstance(d.get("providers"), dict) else {}
        active = d.get("lastUsedProvider")
        block = provs.get(active) if isinstance(provs.get(active), dict) else None
        if not active or block is None:
            return Result(self.name, MANUAL, detail="no active provider in providers.json", manual=self.manual_hint(ctx))
        settings = block.get("settings") if isinstance(block.get("settings"), dict) else None
        if settings is None:
            return Result(self.name, MANUAL, detail=f"provider {active} has no settings block", manual=self.manual_hint(ctx))
        if active in HOSTED:
            return Result(self.name, CANNOT, detail=f"provider {active}: {HOSTED[active]}")
        cur = settings.get("baseUrl")
        if cur and ctx.is_guard_url(cur):
            return Result(self.name, GUARDED, detail=f"{core.tilde(path)} {active}.baseUrl = {cur}")
        if (cur and ctx.is_local_url(cur)) or (not cur and active in LOCAL_PROVIDERS):
            return Result(self.name, LOCAL, detail=f"provider {active}" + (f", baseUrl = {cur}" if cur else ""))
        src = cur or DEFAULTS.get(active)
        if not src:
            return Result(self.name, MANUAL, detail=f"provider {active} is not known to setup", manual=self.manual_hint(ctx))
        new = ctx.to_guard(src)
        if not new:
            return Result(self.name, MANUAL, detail=f"baseUrl {src} is not https; not changed", manual=self.manual_hint(ctx))
        settings["baseUrl"] = new          # replaces in place, or appends as the last key
        text = json.dumps(d, indent=self._indent(raw), ensure_ascii=False) + ("\n" if raw.endswith(b"\n") else "")
        return Result(self.name, CHANGE, detail=f"provider {active}" + (f" via {cur}" if cur else ""),
                      edits=[core.FileEdit(path, text.encode(), f"providers.{active}.settings.baseUrl = {new}")])


def _ext(ctx):
    import glob
    for root in (".vscode", ".vscode-server", ".cursor", ".windsurf"):
        hits = glob.glob(os.path.join(ctx.p(root, "extensions"), "saoudrizwan.claude-dev*"))
        if hits:
            return hits[0]
    return os.path.join(ctx.home, ".nonexistent-cline-ext")


class ClineExtension(Adapter):
    """The Cline VS Code extension stores its provider settings in VS Code's state database: no file to edit."""
    key = "cline-vscode"
    name = "Cline (VS Code extension)"
    config_dirs = (_ext,)

    def manual_hint(self, ctx):
        return (f"in VS Code open Cline, then Settings, API Provider: choose your provider, tick 'Use custom base URL' and set it to "
                f"{ctx.base('openai/v1')} (OpenAI), {ctx.base('anthropic')} (Anthropic) or {ctx.base('openrouter/v1')} (OpenRouter)")

    def inspect(self, ctx):
        return Result(self.name, MANUAL, detail="its settings live in VS Code's own state database, not in a file",
                      manual=self.manual_hint(ctx))


ADAPTERS = [Cline(), ClineExtension()]
