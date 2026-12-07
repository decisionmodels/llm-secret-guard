"""GitHub Copilot CLI with your own key (BYOK). Without BYOK, Copilot's models are called by GitHub's servers and a
local address cannot be set (reported as "cannot guard").

BYOK can live in two places, and setup edits whichever the user already has:
- `COPILOT_PROVIDER_BASE_URL` in a shell start-up file (~/.bashrc, ~/.zshrc, ~/.profile, fish config, PowerShell
  profile). The user's line stays; a managed block with the guarded value is written right after it, so it runs in
  the same place and wins. `--undo` restores the file.
- `baseUrl` of the providers in `$COPILOT_HOME/providers.json` (default ~/.copilot; `COPILOT_PROVIDERS_CONFIG`
  names another file). Keys in that file are kept byte-identical as values.
The Copilot CLI has no other config key for the provider address. When the variable is set, the CLI ignores a
default providers.json, so both are edited when both exist.
"""
import json
import os
import re

from .. import core
from ..core import CANNOT, CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

VAR = "COPILOT_PROVIDER_BASE_URL"
WHY = "hosted Copilot models are called by GitHub's servers (only Copilot CLI with your own key, BYOK, can be guarded)"

_POSIX = re.compile(r"^(?P<ind>[ \t]*)(?:export[ \t]+)?" + VAR + r"=(?P<val>.*?)\r?$")
_FISH = re.compile(r"^(?P<ind>[ \t]*)set[ \t]+(?:-[a-zA-Z]+[ \t]+)*" + VAR + r"[ \t]+(?P<val>.*?)\r?$")
_PS = re.compile(r"^(?P<ind>[ \t]*)\$env:" + VAR + r"[ \t]*=[ \t]*(?P<val>.*?)\r?$", re.I)


def _unquote(v):
    v = v.strip()
    if v[:1] in "\"'":
        end = v.find(v[0], 1)
        return v[1:end] if end > 0 else None
    return re.split(r"[ \t]+#", v)[0].strip().rstrip(";")


def _block_re(comment="#"):
    return re.compile(r"(?:\r?\n)?[ \t]*" + re.escape(f"{comment} {core.BLOCK_BEGIN}") + r".*?" +
                      re.escape(f"{comment} {core.BLOCK_END}") + r"[ \t]*(?=\r?\n|$)", re.S)


class CopilotCLI(Adapter):
    key = "copilot-cli"
    name = "GitHub Copilot CLI"
    tested = "tested"
    binaries = ("copilot",)
    config_dirs = (lambda c: CopilotCLI.home(c),)

    @staticmethod
    def home(ctx):
        return ctx.env.get("COPILOT_HOME") or ctx.p(".copilot")

    def providers_path(self, ctx):
        return ctx.env.get("COPILOT_PROVIDERS_CONFIG") or os.path.join(self.home(ctx), "providers.json")

    def rc_files(self, ctx):
        """(path, kind) of start-up files that may hold the variable."""
        out = []
        if ctx.system != "windows":
            for n in (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv"):
                out.append((ctx.p(n), "posix"))
            out.append((ctx.xdg_config("fish", "config.fish"), "fish"))
        else:
            docs = ctx.p("Documents")
            for d in ("PowerShell", "WindowsPowerShell"):
                out.append((os.path.join(docs, d, "Microsoft.PowerShell_profile.ps1"), "ps"))
        return out

    def manual_hint(self, ctx):
        if ctx.system == "windows":
            line = f'$env:{VAR} = "{ctx.base("openai/v1")}"'
        else:
            line = f'export {VAR}="{ctx.base("openai/v1")}"'
        return (f"where you set {VAR} (your shell start-up file), use {line} (/anthropic for COPILOT_PROVIDER_TYPE=anthropic); "
                f"or change `baseUrl` of the provider in {core.tilde(self.providers_path(ctx))}")

    # ------------------------------------------------------------------------------------------------------
    def _rc(self, ctx, path, kind):
        """None if the file does not set the variable, else ('guarded'|'change'|'local'|'manual', edit, cur)."""
        raw = core.read(path)
        if raw is None:
            return None
        text = raw.decode("utf-8", errors="replace")
        comment = "#"
        base = _block_re(comment).sub("", text, count=1)
        pat = {"posix": _POSIX, "fish": _FISH, "ps": _PS}[kind]
        hit = None
        lines = base.split("\n")
        for i, line in enumerate(lines):
            if line.lstrip().startswith("#"):
                continue
            m = pat.match(line)
            if m:
                hit = (i, m)
        if not hit:
            return None
        i, m = hit
        cur = _unquote(m.group("val"))
        if cur is None or re.search(r"[$`]", cur) and kind != "ps":
            return ("manual", None, m.group("val"))
        if ctx.is_guard_url(cur):
            return ("guarded", None, cur)
        if ctx.is_local_url(cur):
            return ("local", None, cur)
        new = ctx.to_guard(cur)
        if not new:
            return ("manual", None, cur)
        ind = m.group("ind")
        stmt = {"posix": f'export {VAR}="{new}"', "fish": f'set -gx {VAR} "{new}"', "ps": f'$env:{VAR} = "{new}"'}[kind]
        nl = "\r\n" if "\r\n" in text else "\n"
        block = nl.join([f"{ind}{comment} {core.BLOCK_BEGIN}", f"{ind}{stmt}", f"{ind}{comment} {core.BLOCK_END}"])
        lines.insert(i + 1, block + ("\r" if nl == "\r\n" else ""))
        out = "\n".join(lines)
        if text == out:
            return ("guarded", None, cur)
        return ("change", core.FileEdit(path, out.encode("utf-8"), f"{VAR} = {new} (managed block after your line)"), cur)

    def _providers(self, ctx):
        path = self.providers_path(ctx)
        raw = core.read(path)
        if raw is None:
            return None
        d = core.load_json(path)
        provs = d.get("providers")
        if not isinstance(provs, list):
            return None
        changed, seen = False, 0
        new_provs = []
        notes = []
        for p in provs:
            if isinstance(p, dict) and isinstance(p.get("baseUrl"), str) and p["baseUrl"]:
                seen += 1
                u = p["baseUrl"]
                if ctx.is_guard_url(u) or ctx.is_local_url(u):
                    new_provs.append(p)
                    continue
                if "?" in u:
                    raise core.ConfigError(f"provider {p.get('name')!r} has a baseUrl with query parameters; set it by hand")
                g = ctx.to_guard(u)
                if not g:
                    raise core.ConfigError(f"provider {p.get('name')!r} has a non-https baseUrl")
                new_provs.append({**p, "baseUrl": g})
                notes.append(f"{p.get('name', '?')} = {g}")
                changed = True
            else:
                new_provs.append(p)
        if not seen:
            return None
        if not changed:
            return ("guarded", None, "")
        d = dict(d)
        d["providers"] = new_provs
        return ("change", core.FileEdit(path, core.dump_json(d), "providers.json baseUrl: " + ", ".join(notes)), "")

    def inspect(self, ctx):
        edits, states, shown = [], [], []
        try:
            prov = self._providers(ctx)
        except core.ConfigError as e:
            return Result(self.name, MANUAL, detail=str(e), manual=self.manual_hint(ctx))
        if prov:
            states.append(prov[0])
            if prov[1]:
                edits.append(prov[1])
        for path, kind in self.rc_files(ctx):
            r = self._rc(ctx, path, kind)
            if not r:
                continue
            states.append(r[0])
            shown.append(core.tilde(path))
            if r[1]:
                edits.append(r[1])
            if r[0] == "manual":
                return Result(self.name, MANUAL, detail=f"{core.tilde(path)} sets {VAR} to a value setup cannot read ({r[2]}) or not https",
                              manual=self.manual_hint(ctx))
        envv = ctx.env.get(VAR)
        if not states:
            if envv:
                if ctx.is_guard_url(envv):
                    return Result(self.name, GUARDED, detail=f"{VAR} in your shell = {envv}")
                return Result(self.name, MANUAL, detail=f"{VAR} is set in your environment, not in a file setup edits",
                              manual=self.manual_hint(ctx))
            return Result(self.name, CANNOT, detail=WHY)
        if edits:
            return Result(self.name, CHANGE, detail="BYOK provider in " + ", ".join(shown or ["providers.json"]), edits=edits)
        if "local" in states and "guarded" not in states:
            return Result(self.name, LOCAL, detail="BYOK provider on this machine")
        return Result(self.name, GUARDED, detail="BYOK provider already points at the guard")


ADAPTERS = [CopilotCLI()]
