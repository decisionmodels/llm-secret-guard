"""OpenClaw: models.providers.<provider>.baseUrl in ~/.openclaw/openclaw.json for every built-in provider the
agent's models use (openai, anthropic, openrouter, google). OpenClaw lets models.providers.<built-in>.baseUrl
override the built-in URL without redeclaring the provider or its models; keys and auth profiles are untouched.

Config path: $OPENCLAW_CONFIG_PATH, else $OPENCLAW_STATE_DIR/openclaw.json, else ~/.openclaw/openclaw.json
(the same on Linux, macOS and Windows; $OPENCLAW_HOME replaces the home directory).

The file is JSON5 by contract. Plain JSON is rewritten (same values, 2-space indent). A file with comments, unquoted
keys or trailing commas is not rewritten: the agent is reported as manual with `openclaw config set` commands, which
OpenClaw itself runs as one validated write."""
import os

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

DEFAULTS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "openrouter": "https://openrouter.ai/api/v1",
    "google": "https://generativelanguage.googleapis.com/v1beta",
}
LOCAL_PROVIDERS = ("ollama", "lmstudio", "llama-cpp", "vllm", "sglang")


def _refs(d):
    """Provider ids named in the agent model settings ("provider/model" strings)."""
    found = []

    def take(v):
        if isinstance(v, str) and "/" in v:
            found.append(v.split("/", 1)[0].strip().lower())
        elif isinstance(v, list):
            for x in v:
                take(x)
        elif isinstance(v, dict):
            for k in ("primary", "fallbacks"):
                take(v.get(k))

    def agent(a):
        if not isinstance(a, dict):
            return
        for k in ("model", "imageModel"):
            take(a.get(k))
        if isinstance(a.get("models"), dict):
            for k in a["models"]:
                take(k)

    ag = d.get("agents") if isinstance(d.get("agents"), dict) else {}
    agent(ag.get("defaults"))
    for a in ag.get("list") or []:
        agent(a)
    return list(dict.fromkeys(p for p in found if p))


class OpenClaw(Adapter):
    key = "openclaw"
    name = "OpenClaw"
    tested = "tested"
    binaries = ("openclaw",)

    def state_dir(self, ctx):
        s = ctx.env.get("OPENCLAW_STATE_DIR", "").strip()
        if s:
            return os.path.expanduser(s)
        h = ctx.env.get("OPENCLAW_HOME", "").strip()
        return os.path.join(os.path.expanduser(h) if h else ctx.home, ".openclaw")

    def config_path(self, ctx):
        c = ctx.env.get("OPENCLAW_CONFIG_PATH", "").strip()
        if c:
            c = os.path.expanduser(c)
            return c if os.path.isabs(c) else os.path.join(self.state_dir(ctx), c)
        return os.path.join(self.state_dir(ctx), "openclaw.json")

    def detect(self, ctx):
        return bool(ctx.which("openclaw")) or os.path.isdir(self.state_dir(ctx)) or os.path.exists(self.config_path(ctx))

    def _cmds(self, ctx, providers):
        out = []
        for p in providers:
            new = ctx.to_guard(DEFAULTS[p]) if p in DEFAULTS else None
            if new:
                out.append(f"openclaw config set models.providers.{p}.baseUrl {new}")
        return out

    def manual_hint(self, ctx):
        cmds = self._cmds(ctx, ("openai", "anthropic", "openrouter", "google"))
        return ("run the command for each provider you use (OpenClaw edits its own config in one validated write): "
                + "; ".join(cmds))

    def inspect(self, ctx):
        path = self.config_path(ctx)
        shown = core.tilde(path)
        try:
            d = core.load_json(path)
        except core.ConfigError as e:
            return Result(self.name, MANUAL, detail=str(e), manual=self.manual_hint(ctx))
        if core.read(path) is None or not d:
            return Result(self.name, MANUAL, detail=f"{shown} has no model settings yet (run `openclaw configure` first)",
                          manual=self.manual_hint(ctx))
        refs = _refs(d)
        provs = ((d.get("models") or {}).get("providers") if isinstance(d.get("models"), dict) else None)
        provs = provs if isinstance(provs, dict) else {}
        if not refs:
            return Result(self.name, MANUAL, detail=f"no agents.defaults.model in {shown}; OpenClaw falls back to its built-in default",
                          manual=self.manual_hint(ctx))
        sets, guarded, local, skipped = {}, [], [], []
        for p in refs:
            entry = provs.get(p) if isinstance(provs.get(p), dict) else {}
            cur = entry.get("baseUrl") if isinstance(entry.get("baseUrl"), str) else None
            if cur and ctx.is_guard_url(cur):
                guarded.append(p)
            elif cur and ctx.is_local_url(cur) or (not cur and p in LOCAL_PROVIDERS):
                local.append(p)
            elif cur or p in DEFAULTS:
                new = ctx.to_guard(cur or DEFAULTS[p])
                if new:
                    sets[p] = (new, cur)
                else:
                    skipped.append(f"{p} (baseUrl {cur} is not https)")
            else:
                skipped.append(f"{p} (not routable through a base URL)")
        if not sets:
            if guarded and not skipped:
                return Result(self.name, GUARDED, detail=f"{shown} models.providers.{{{','.join(guarded)}}}.baseUrl")
            if local and not guarded and not skipped:
                return Result(self.name, LOCAL, detail=f"models on this machine: {', '.join(local)}")
            return Result(self.name, MANUAL, detail="; ".join(skipped) or "nothing to change", manual=self.manual_hint(ctx))
        nd = dict(d)
        models = dict(nd["models"]) if isinstance(nd.get("models"), dict) else {}
        np_ = dict(provs)
        for p, (new, _) in sets.items():
            np_[p] = {**(provs.get(p) if isinstance(provs.get(p), dict) else {}), "baseUrl": new}
        models["providers"] = np_
        nd["models"] = models
        detail = ", ".join(f"{p}" + (f" via {c}" if c else "") for p, (_, c) in sets.items())
        if skipped:
            detail += "; not covered: " + ", ".join(skipped)
        return Result(self.name, CHANGE, detail=detail, edits=[core.FileEdit(
            path, core.dump_json(nd), "; ".join(f"models.providers.{p}.baseUrl = {n}" for p, (n, _) in sets.items()))])


ADAPTERS = [OpenClaw()]
