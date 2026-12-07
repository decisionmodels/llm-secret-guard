"""Zed with your own API keys: `language_models.<provider>.api_url` in Zed's settings.json.

Settings file: ~/.config/zed/settings.json on Linux and macOS (XDG_CONFIG_HOME honoured), %APPDATA%\\Zed\\settings.json
on Windows. It is JSONC and Zed's own template is full of comments, so most real files are reported as manual (with
the exact snippet); a plain JSON file is edited. Zed's hosted models (provider "zed.dev", the Zed subscription) and
GitHub Copilot Chat inside Zed are called by Zed's / GitHub's servers and cannot be guarded.
"""
import json
import os

from .. import core
from ..core import CANNOT, CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

# language_models key -> default api_url (what Zed uses when none is set)
DEFAULTS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "google": "https://generativelanguage.googleapis.com",
    "openrouter": "https://openrouter.ai/api/v1",
}
LOCAL_PROVIDERS = ("ollama", "lmstudio")
HOSTED = ("zed.dev", "copilot_chat")


class Zed(Adapter):
    key = "zed"
    name = "Zed (own API keys)"
    binaries = ("zed", "zeditor", "zed-editor")

    def __init__(self):
        self.config_dirs = (lambda c: os.path.dirname(self.settings_path(c)),)

    def settings_path(self, ctx):
        if ctx.system == "windows":
            return ctx.appdata("Zed", "settings.json")
        return ctx.xdg_config("zed", "settings.json") if ctx.system == "linux" else ctx.p(".config", "zed", "settings.json")

    def manual_hint(self, ctx):
        snippet = ", ".join(f'"{k}": {{"api_url": "{ctx.to_guard(v)}"}}' for k, v in DEFAULTS.items() if k in ("openai", "anthropic"))
        return (f'in {core.tilde(self.settings_path(ctx))} add (merge into an existing "language_models" if there is one): '
                f'"language_models": {{{snippet}}} (use the provider you chose: google = {ctx.base("gemini")}, '
                f'openrouter = {ctx.base("openrouter/v1")}). Hosted Zed models (Zed subscription) and Copilot Chat in Zed '
                f"cannot be guarded; pick a model with your own API key as default")

    def inspect(self, ctx):
        path = self.settings_path(ctx)
        raw = core.read(path)
        if raw is None or not raw.strip():
            return Result(self.name, MANUAL, detail="no Zed settings with your own API keys found", manual=self.manual_hint(ctx))
        d = core.load_json(path)    # ConfigError for comments / JSONC -> manual
        lm = d.get("language_models") if isinstance(d.get("language_models"), dict) else {}
        agent = d.get("agent") if isinstance(d.get("agent"), dict) else (d.get("assistant") if isinstance(d.get("assistant"), dict) else {})
        dm = agent.get("default_model") if isinstance(agent.get("default_model"), dict) else {}
        default = dm.get("provider")
        use = [k for k, v in lm.items() if isinstance(v, dict) and (v.get("api_url") or "available_models" in v) and k != "openai_compatible"]
        if default and default not in HOSTED and default not in use:
            use.append(default)
        compat = lm.get("openai_compatible") if isinstance(lm.get("openai_compatible"), dict) else {}
        if not use and not compat:
            why = "the default model is a hosted Zed model (Zed's servers call it)" if default in (None, *HOSTED) else "no own-key provider"
            return Result(self.name, CANNOT, detail=f"{why}; choose a model with your own API key to guard it")
        lm = dict(lm)
        todo, guarded, local, unknown = [], [], [], []
        for k in use:
            blk = dict(lm.get(k) if isinstance(lm.get(k), dict) else {})
            cur = blk.get("api_url")
            if cur and ctx.is_guard_url(cur):
                guarded.append(k)
            elif (cur and ctx.is_local_url(cur)) or (not cur and k in LOCAL_PROVIDERS):
                local.append(k)
            else:
                new = ctx.to_guard(cur or DEFAULTS.get(k, ""))
                if not new:
                    unknown.append(k)
                    continue
                blk["api_url"] = new
                lm[k] = blk
                todo.append(k)
        for name, blk in compat.items():
            cur = blk.get("api_url") if isinstance(blk, dict) else None
            if cur and ctx.is_guard_url(cur):
                guarded.append(f"openai_compatible.{name}")
            elif cur and ctx.is_local_url(cur):
                local.append(f"openai_compatible.{name}")
            else:
                new = ctx.to_guard(cur) if cur else None
                if not new:
                    unknown.append(f"openai_compatible.{name}")
                    continue
                lm["openai_compatible"] = {**compat, name: {**blk, "api_url": new}}
                compat = lm["openai_compatible"]
                todo.append(f"openai_compatible.{name}")
        extra = f"; not covered: {', '.join(unknown)}" if unknown else ""
        if todo:
            d = dict(d)
            d["language_models"] = lm
            indent = 2
            for line in raw.decode("utf-8", "replace").splitlines()[1:]:
                if line.strip() and line[0] in " \t":
                    indent = "\t" if line[0] == "\t" else len(line) - len(line.lstrip(" "))
                    break
            text = json.dumps(d, indent=indent, ensure_ascii=False) + ("\n" if raw.endswith(b"\n") else "")
            return Result(self.name, CHANGE, detail=f"providers {', '.join(todo)}{extra}",
                          edits=[core.FileEdit(path, text.encode(), "language_models." + ", ".join(todo) + ".api_url")])
        if unknown:
            return Result(self.name, MANUAL, detail=f"provider(s) setup cannot map: {', '.join(unknown)}", manual=self.manual_hint(ctx))
        if guarded:
            return Result(self.name, GUARDED, detail=f"api_url set for {', '.join(guarded)}")
        return Result(self.name, LOCAL, detail="models run on this machine")


ADAPTERS = [Zed()]
