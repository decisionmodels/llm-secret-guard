"""OpenCode: provider.<id>.options.baseURL in ~/.config/opencode/opencode.json (JSON or comment-free JSONC).

The same code serves Kilo Code CLI (a fork with the same config schema); kilo.py imports `OpenCodeFamily`.

What setup writes, per provider the user has:
  {"provider": {"openai": {"options": {"baseURL": "http://127.0.0.1:PORT/openai/v1"}}}}
The API key stays where it is (auth.json, an env var or an `apiKey` already in the config); nothing is copied.

Providers: those in the config file (an existing options.baseURL is mapped through ctx.to_guard), those logged in
through auth.json (only its key names are read) and those with an API key in the environment. If none is found,
anthropic and openai are added.

OpenAI with a ChatGPT login (OAuth) is NOT routed: OpenCode's built-in Codex plugin replaces the request URL with
https://chatgpt.com/backend-api/codex/responses inside its own fetch, so a baseURL is ignored. Setup reports it
and leaves that provider alone instead of showing a false "guarded".
"""
import json
import os

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

# provider id -> (default base URL of its SDK, env vars that enable it)
KNOWN = {
    "anthropic": ("https://api.anthropic.com/v1", ("ANTHROPIC_API_KEY",)),
    "openai": ("https://api.openai.com/v1", ("OPENAI_API_KEY",)),
    "openrouter": ("https://openrouter.ai/api/v1", ("OPENROUTER_API_KEY",)),
    "google": ("https://generativelanguage.googleapis.com/v1beta",
               ("GOOGLE_GENERATIVE_AI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY")),
}
FALLBACK = ("anthropic", "openai")
OAUTH_KEYS = {"refresh", "access", "expires"}   # key names of an OAuth entry in auth.json (API entries have "key")


def detect_indent(raw):
    """Indent of a JSON file as written (2 spaces if unknown): keeps the diff small for 4-space and tab files."""
    for line in raw.decode("utf-8", "replace").splitlines():
        stripped = line.lstrip(" \t")
        if stripped and stripped != line and not stripped.startswith(("//", "/*")):
            lead = line[:len(line) - len(stripped)]
            return "\t" if lead.startswith("\t") else len(lead)
    return 2


def dump_like(raw, data):
    """JSON bytes for `data` in the style of the original file (indent, trailing newline, BOM)."""
    indent = detect_indent(raw) if raw else 2
    text = json.dumps(data, indent=indent, ensure_ascii=False)
    if not raw or raw.rstrip(b" \t\r").endswith(b"\n"):
        text += "\n"
    out = text.encode()
    return (b"\xef\xbb\xbf" + out) if raw and raw.startswith(b"\xef\xbb\xbf") else out


class OpenCodeFamily(Adapter):
    """Shared by OpenCode and Kilo Code CLI. Subclasses set the names and where the files live."""
    env_prefix = "OPENCODE"           # OPENCODE_CONFIG (one extra file) and OPENCODE_CONFIG_DIR (one extra directory)
    dirname = "opencode"              # <xdg config>/<dirname>, <xdg data>/<dirname>/auth.json
    stems = ("opencode",)             # file names read in each config directory, <stem>.json and <stem>.jsonc
    write_stem = "opencode"           # file setup creates when none exists
    legacy = ("config.json",)         # extra legacy names read in the global directory

    # locations ---------------------------------------------------------------------------------------------
    def config_dir(self, ctx):
        return ctx.xdg_config(self.dirname)

    def data_dir(self, ctx):
        base = ctx.env.get("XDG_DATA_HOME") or ctx.p(".local", "share")
        return os.path.join(base, self.dirname)

    def auth_paths(self, ctx):
        return [os.path.join(self.data_dir(ctx), "auth.json")]

    def config_files(self, ctx):
        """Existing config files in the order the agent merges them (later wins)."""
        dirs = [self.config_dir(ctx)]
        extra = ctx.env.get(self.env_prefix + "_CONFIG_DIR")
        files = []
        for i, d in enumerate([dirs[0]] + ([extra] if extra else [])):
            names = list(self.legacy if i == 0 else ())
            for stem in self.stems:
                names += [stem + ".jsonc", stem + ".json"]
            files += [os.path.join(d, n) for n in names]
        if ctx.env.get(self.env_prefix + "_CONFIG"):
            files.append(ctx.env[self.env_prefix + "_CONFIG"])
        return [f for f in files if os.path.isfile(f)]

    def primary(self, ctx):
        """File where new providers go: an existing global <write_stem>.json/.jsonc, else a new .json."""
        d = self.config_dir(ctx)
        for ext in (".json", ".jsonc"):
            p = os.path.join(d, self.write_stem + ext)
            if os.path.isfile(p):
                return p
        return os.path.join(d, self.write_stem + ".json")

    def detect(self, ctx):
        return super().detect(ctx) or os.path.isdir(self.config_dir(ctx))

    def manual_hint(self, ctx):
        base = ctx.base("openai") + "/v1"
        return (f'add to {core.tilde(self.primary(ctx))}: "provider": {{"openai": {{"options": {{"baseURL": "{base}"}}}}}} '
                f'(same for each provider you use: anthropic {ctx.base("anthropic")}/v1, openrouter {ctx.base("openrouter")}/v1, '
                f'google {ctx.base("gemini")}/v1beta)')

    # auth.json: key names only -----------------------------------------------------------------------------
    def logged_in(self, ctx):
        """{provider id: 'oauth' | 'key'} from auth.json. Reads provider ids and each entry's key NAMES, never values."""
        out = {}
        for p in self.auth_paths(ctx):
            try:
                d = core.load_json(p)
            except core.ConfigError:
                continue
            for pid, entry in d.items():
                if isinstance(entry, dict):
                    out[pid] = "oauth" if OAUTH_KEYS & set(entry) else "key"
                else:
                    out[pid] = "key"
        return out

    # inspect -----------------------------------------------------------------------------------------------
    def inspect(self, ctx):
        files = {}                                  # path -> parsed dict (ConfigError => MANUAL for the agent)
        for p in self.config_files(ctx):
            files[p] = core.load_json(p)
        primary = self.primary(ctx)
        files.setdefault(primary, {})
        raw = {p: core.read(p) or b"" for p in files}

        auth = self.logged_in(ctx)
        # provider id -> (file, existing baseURL or None)
        found = {}
        for p, d in files.items():
            provs = d.get("provider")
            if isinstance(provs, dict):
                for pid, conf in provs.items():
                    opts = conf.get("options") if isinstance(conf, dict) else None
                    url = opts.get("baseURL") if isinstance(opts, dict) else None
                    if pid not in found or url:
                        found[pid] = (p, url if isinstance(url, str) and url else None)
        wanted = [pid for pid in KNOWN if pid in found or pid in auth
                  or any(ctx.env.get(v) for v in KNOWN[pid][1])]
        for pid in found:
            if pid not in wanted and found[pid][1]:
                wanted.append(pid)                  # custom provider with its own baseURL
        notes, guarded, local, changed, skipped = [], [], [], [], []
        if not wanted:
            wanted = list(FALLBACK)

        new = {p: json.loads(json.dumps(d)) for p, d in files.items()}
        for pid in wanted:
            src, cur = found.get(pid, (primary, None))
            if pid == "openai" and auth.get("openai") == "oauth":
                skipped.append("openai (ChatGPT login: OpenCode sends it straight to chatgpt.com, a baseURL is ignored)"
                               if self.key == "opencode" else "openai (ChatGPT login is not routed)")
                continue
            if cur and ctx.is_guard_url(cur):
                guarded.append(pid)
                continue
            if cur and ctx.is_local_url(cur):
                local.append(pid)
                continue
            target = ctx.to_guard(cur or KNOWN[pid][0]) if (cur or pid in KNOWN) else None
            if not target:
                skipped.append(f"{pid} (baseURL {cur or '?'} is not https or unknown)")
                continue
            provs = new[src].setdefault("provider", {})
            if not isinstance(provs, dict):
                raise core.ConfigError(f"{core.tilde(src)}: provider is not an object")
            conf = provs.setdefault(pid, {})
            opts = conf.setdefault("options", {})
            if not isinstance(conf, dict) or not isinstance(opts, dict):
                raise core.ConfigError(f"{core.tilde(src)}: provider.{pid} has an unexpected shape")
            opts["baseURL"] = target
            changed.append((src, pid, target))

        other = sorted(p for p in auth if p not in KNOWN and p not in found)
        if other:
            notes.append("not routed (no baseURL known): " + ", ".join(other))
        if skipped:
            notes.append("skipped: " + "; ".join(skipped))
        detail = "; ".join(filter(None, [
            ("providers " + ", ".join(p for _, p, _ in changed)) if changed else "",
            ("already guarded: " + ", ".join(guarded)) if guarded else "",
            ("local: " + ", ".join(local)) if local else "",
            *notes]))
        if changed:
            edits = []
            for p in files:
                mine = [(pid, t) for s, pid, t in changed if s == p]
                if mine:
                    edits.append(core.FileEdit(p, dump_like(raw[p], new[p]),
                                               ", ".join(f"provider.{pid}.options.baseURL = {t}" for pid, t in mine)))
            return Result(self.name, CHANGE, edits=edits, detail=detail)
        if guarded:
            return Result(self.name, GUARDED, detail=detail)
        if local and not skipped:
            return Result(self.name, LOCAL, detail=detail)
        hint = self.manual_hint(ctx)
        if any("ChatGPT login" in x for x in skipped):
            hint = (f"to guard OpenAI, log in with an API key instead of ChatGPT ({self.dirname} auth login, choose OpenAI, "
                    f"API key) and run setup again; " + hint)
        return Result(self.name, MANUAL, detail=detail or "no provider that can be routed", manual=hint)


class OpenCode(OpenCodeFamily):
    key = "opencode"
    name = "OpenCode"
    binaries = ("opencode",)
    tested = "tested"
    config_dirs = ()


ADAPTERS = [OpenCode()]
