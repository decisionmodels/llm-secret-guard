"""Claude Code: env.ANTHROPIC_BASE_URL in ~/.claude/settings.json (works for the CLI and the IDE extensions,
for API keys and the Claude subscription login)."""
from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

VAR = "ANTHROPIC_BASE_URL"
DEFAULT = "https://api.anthropic.com"


class ClaudeCode(Adapter):
    key = "claude-code"
    name = "Claude Code"
    tested = "tested"
    binaries = ("claude",)
    config_dirs = (lambda c: c.p(".claude"),)

    def settings_path(self, ctx):
        return ctx.env.get("CLAUDE_CONFIG_DIR") and __import__("os").path.join(ctx.env["CLAUDE_CONFIG_DIR"], "settings.json") \
            or ctx.p(".claude", "settings.json")

    def manual_hint(self, ctx):
        return f'add to {core.tilde(self.settings_path(ctx))}: "env": {{"{VAR}": "{ctx.base("anthropic")}"}}'

    def inspect(self, ctx):
        path = self.settings_path(ctx)
        d = core.load_json(path)
        env = d.get("env") if isinstance(d.get("env"), dict) else {}
        for v in ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL"):
            val = env.get(v, ctx.env.get(v))
            if val not in (None, "", "0", "false"):
                return Result(self.name, MANUAL, detail=f"{v} is set: Bedrock/Vertex traffic is not routed through the guard",
                              manual="Bedrock and Vertex are not supported by setup")
        cur = env.get(VAR)
        shell = ctx.env.get(VAR)
        if cur and ctx.is_guard_url(cur):
            note = "" if not shell or ctx.is_guard_url(shell) else f" (but {VAR} in your shell points elsewhere: {shell})"
            return Result(self.name, GUARDED, detail=f"{core.tilde(path)} env.{VAR} = {cur}{note}")
        if cur and ctx.is_local_url(cur):
            return Result(self.name, LOCAL, detail=f"env.{VAR} = {cur}")
        new = ctx.to_guard(cur or shell or DEFAULT)
        if not new:
            return Result(self.name, MANUAL, detail=f"{VAR} = {cur or shell} is not a plain https URL (or holds credentials); not changed", manual=self.manual_hint(ctx))
        d = dict(d)
        d["env"] = {**env, VAR: new}
        return Result(self.name, CHANGE, detail=f"Anthropic API{' via ' + (cur or shell) if (cur or shell) else ''}",
                      edits=[core.FileEdit(path, core.dump_json(d), f"env.{VAR} = {new}")])


ADAPTERS = [ClaudeCode()]
