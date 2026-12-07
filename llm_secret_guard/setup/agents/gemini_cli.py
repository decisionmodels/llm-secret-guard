"""Gemini CLI: GOOGLE_GEMINI_BASE_URL in ~/.gemini/.env (the CLI loads that file at start, and variables already in
the process environment win). Only the API-key mode (`gemini-api-key`, or no type chosen but an API key present)
talks to the Gemini API from this machine and honours the variable. Google login (Code Assist), Vertex AI and Cloud
Shell go to other Google endpoints, so they are reported as "cannot guard".

Source facts (gemini-cli 0.72): ~/.gemini/.env is read only when the workspace is trusted, and only the first .env
found is read (a project .env or <project>/.gemini/.env found earlier shadows it). In an untrusted workspace the
CLI loads only the key variables from .env, so the base URL does not apply there. GEMINI_CLI_HOME moves ~/.gemini.
Setup never touches settings.json (auth type, trust).
"""
import os
import re

from .. import core
from ..core import CANNOT, CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

VAR = "GOOGLE_GEMINI_BASE_URL"
DEFAULT = "https://generativelanguage.googleapis.com"
LOGIN_TYPES = {
    "oauth-personal": "Google login sends requests to Google's Code Assist service",
    "vertex-ai": "Vertex AI uses other Google endpoints",
    "cloud-shell": "Cloud Shell uses Google's Code Assist service",
    "compute-default-credentials": "Compute credentials use Google's Code Assist service",
}


def _env_value(text, var):
    """Last unquoted value of `[export ]VAR=value` in dotenv text, or None."""
    val = None
    for line in text.splitlines():
        m = re.match(r"^\s*(?:export\s+)?" + var + r"\s*=\s*(.*?)\s*$", line)
        if m:
            v = m.group(1)
            if v[:1] in "\"'" and v.endswith(v[0]) and len(v) > 1:
                v = v[1:-1]
            else:
                v = re.split(r"\s+#", v)[0].strip()
            val = v
    return val


class GeminiCLI(Adapter):
    key = "gemini-cli"
    name = "Gemini CLI"
    tested = "tested"
    binaries = ("gemini",)
    config_dirs = (lambda c: GeminiCLI.dir(c),)

    @staticmethod
    def dir(ctx):
        return os.path.join(ctx.env.get("GEMINI_CLI_HOME") or ctx.home, ".gemini")

    def env_path(self, ctx):
        return os.path.join(self.dir(ctx), ".env")

    def manual_hint(self, ctx):
        line = f'export {VAR}="{ctx.base("gemini")}"' if ctx.system != "windows" else f'$env:{VAR}="{ctx.base("gemini")}"'
        return (f"API-key mode only: add {VAR}={ctx.base('gemini')} to {core.tilde(self.env_path(ctx))}, "
                f"or set it in your shell: {line}")

    def inspect(self, ctx):
        gdir = self.dir(ctx)
        settings = os.path.join(gdir, "settings.json")
        try:
            sd = core.load_json(settings)
        except core.ConfigError:
            # settings.json may hold comments; the auth type cannot be read, so do not guess
            return Result(self.name, MANUAL, detail=f"{core.tilde(settings)} has comments, so the auth type cannot be read safely",
                          manual=self.manual_hint(ctx))
        sec = sd.get("security") if isinstance(sd.get("security"), dict) else {}
        auth = sec.get("auth") if isinstance(sec.get("auth"), dict) else {}
        typ = auth.get("selectedType")
        envp = self.env_path(ctx)
        raw = core.read(envp)
        text = raw.decode("utf-8") if raw else ""
        if typ in LOGIN_TYPES:
            return Result(self.name, CANNOT, detail=f"auth type {typ}: {LOGIN_TYPES[typ]}, so a local address cannot be set. "
                                                    "Switch to an API key (auth type gemini-api-key) to guard it")
        if typ not in ("gemini-api-key", "gateway"):
            has_key = any(ctx.env.get(k) for k in ("GEMINI_API_KEY",)) or _env_value(text, "GEMINI_API_KEY") is not None
            if ctx.env.get("GOOGLE_GENAI_USE_VERTEXAI") == "true" or ctx.env.get("GOOGLE_GENAI_USE_GCA") == "true" or not has_key:
                return Result(self.name, CANNOT, detail="no API-key mode chosen (Google login or Vertex AI: other Google endpoints). "
                                                        "Choose an API key in Gemini CLI to guard it")
        cur = _env_value(text, VAR)
        shell = ctx.env.get(VAR)
        if cur and ctx.is_guard_url(cur):
            return Result(self.name, GUARDED, detail=f"{core.tilde(envp)} {VAR} = {cur}")
        if cur and ctx.is_local_url(cur) and core.has_block(text):
            cur = None          # our own block from an earlier run on another port: rewrite it
        if cur and ctx.is_local_url(cur):
            return Result(self.name, LOCAL, detail=f"{VAR} = {cur}")
        if shell and ctx.is_guard_url(shell) and not cur:
            return Result(self.name, GUARDED, detail=f"{VAR} in your shell = {shell}")
        src = cur or shell or DEFAULT
        new = ctx.to_guard(src)
        if not new:
            return Result(self.name, MANUAL, detail=f"{VAR} = {src} is not https; not changed", manual=self.manual_hint(ctx))
        out = core.managed_block(text, [f"{VAR}={new}"])
        note = "Gemini API key" + (f" via {src}" if src != DEFAULT else "") + "; trusted folders only, and a project .env/.gemini/.env found first wins"
        return Result(self.name, CHANGE, detail=note,
                      edits=[core.FileEdit(envp, out.encode("utf-8"), f"{VAR} = {new}")])


ADAPTERS = [GeminiCLI()]
