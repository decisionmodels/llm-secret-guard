"""pi (pi-coding-agent): providers.<id>.baseUrl in <agent dir>/models.json (default ~/.pi/agent/models.json).

pi documents this as "Overriding Built-in Providers": a provider entry with only `baseUrl` keeps every built-in model
and the provider's existing login (OAuth or key); nothing else is copied or changed. The agent dir can be moved with
PI_CODING_AGENT_DIR.

Written for the built-in providers the user has (auth.json keys, an API key in the environment, defaultProvider in
settings.json, or an entry already in models.json) among anthropic, openai, openrouter and google, defaulting to
anthropic and openai. An existing providers.<id>.baseUrl (a custom provider) is mapped through ctx.to_guard.

Not routed: `openai-codex` (ChatGPT login) and `github-copilot`, which use their own endpoints and login flows; setup
lists them in the plan so a "guarded" never hides them."""
import os

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter
from .opencode import dump_like

# provider id -> (default baseUrl in pi, env vars)
KNOWN = {
    "anthropic": ("https://api.anthropic.com", ("ANTHROPIC_API_KEY", "ANTHROPIC_OAUTH_TOKEN")),
    "openai": ("https://api.openai.com/v1", ("OPENAI_API_KEY",)),
    "openrouter": ("https://openrouter.ai/api/v1", ("OPENROUTER_API_KEY",)),
    "google": ("https://generativelanguage.googleapis.com/v1beta", ("GEMINI_API_KEY",)),
}
FALLBACK = ("anthropic", "openai")
NOT_ROUTED = {"openai-codex": "ChatGPT login", "github-copilot": "GitHub Copilot login"}


class Pi(Adapter):
    key = "pi"
    name = "pi"
    tested = "tested"
    binaries = ("pi",)
    config_dirs = (lambda c: Pi.agent_dir(c),)

    @staticmethod
    def agent_dir(ctx):
        d = ctx.env.get("PI_CODING_AGENT_DIR")
        if d:
            return ctx.p(d[2:]) if d.startswith("~/") else d
        return ctx.p(".pi", "agent")

    def models_path(self, ctx):
        return os.path.join(self.agent_dir(ctx), "models.json")

    def manual_hint(self, ctx):
        return (f'add to {core.tilde(self.models_path(ctx))}: {{"providers": {{"anthropic": {{"baseUrl": "{ctx.base("anthropic")}"}}, '
                f'"openai": {{"baseUrl": "{ctx.base("openai")}/v1"}}}}}} (openrouter: {ctx.base("openrouter")}/v1, '
                f'google: {ctx.base("gemini")}/v1beta)')

    def inspect(self, ctx):
        path = self.models_path(ctx)
        raw = core.read(path)
        d = core.load_json(path)
        provs = d.get("providers")
        if provs is not None and not isinstance(provs, dict):
            raise core.ConfigError(f"{core.tilde(path)}: providers is not an object")
        provs = provs or {}
        try:
            auth = core.load_json(os.path.join(self.agent_dir(ctx), "auth.json"))
        except core.ConfigError:
            auth = {}
        try:
            default = core.load_json(os.path.join(self.agent_dir(ctx), "settings.json")).get("defaultProvider")
        except core.ConfigError:
            default = None
        wanted = [p for p in KNOWN if p in provs or p in auth or p == default or any(ctx.env.get(v) for v in KNOWN[p][1])]
        for pid, conf in provs.items():
            if pid not in wanted and isinstance(conf, dict) and conf.get("baseUrl"):
                wanted.append(pid)
        if not wanted:
            wanted = list(FALLBACK)

        new = {k: v for k, v in d.items()}
        new_provs = {k: (dict(v) if isinstance(v, dict) else v) for k, v in provs.items()}
        changed, guarded, local, skipped = [], [], [], []
        for pid in wanted:
            conf = new_provs.get(pid, {})
            if not isinstance(conf, dict):
                skipped.append(f"{pid} (unexpected shape)")
                continue
            cur = conf.get("baseUrl") if isinstance(conf.get("baseUrl"), str) else None
            if cur and ctx.is_guard_url(cur):
                guarded.append(pid)
                continue
            if cur and ctx.is_local_url(cur):
                local.append(pid)
                continue
            target = ctx.to_guard(cur or KNOWN[pid][0]) if (cur or pid in KNOWN) else None
            if not target:
                skipped.append(f"{pid} (baseUrl {cur or '?'} is not https)")
                continue
            conf["baseUrl"] = target
            new_provs[pid] = conf
            changed.append((pid, target))
        notes = []
        other = [f"{p} ({NOT_ROUTED[p]})" for p in NOT_ROUTED if p in auth]
        if other:
            notes.append("not routed: " + ", ".join(other))
        if skipped:
            notes.append("skipped: " + "; ".join(skipped))
        detail = "; ".join(filter(None, [
            ("providers " + ", ".join(p for p, _ in changed)) if changed else "",
            ("already guarded: " + ", ".join(guarded)) if guarded else "",
            ("local: " + ", ".join(local)) if local else "", *notes]))
        if changed:
            new["providers"] = new_provs
            return Result(self.name, CHANGE, detail=detail,
                          edits=[core.FileEdit(path, dump_like(raw or b"", new),
                                               ", ".join(f"providers.{p}.baseUrl = {t}" for p, t in changed))])
        if guarded:
            return Result(self.name, GUARDED, detail=detail)
        if local and not skipped:
            return Result(self.name, LOCAL, detail=detail)
        return Result(self.name, MANUAL, detail=detail or "no provider that can be routed", manual=self.manual_hint(ctx))


ADAPTERS = [Pi()]
