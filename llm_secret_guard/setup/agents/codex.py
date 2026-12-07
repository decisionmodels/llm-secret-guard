"""Codex CLI: a `guarded` model provider in $CODEX_HOME/config.toml (default ~/.codex/config.toml).

Python 3.10 has no TOML library, so the file is edited as text, line-exactly; everything else in it stays
byte-identical. Two cases:

1. No top-level `model_provider` (or "openai"): insert `model_provider = "guarded"` among the top-level keys (before the
   first [table]) and append a `[model_providers.guarded]` table:

       name = "guarded"
       base_url = "http://127.0.0.1:PORT/chatgpt"      # ChatGPT login   (/openai/v1 for an API key)
       wire_api = "responses"
       requires_openai_auth = true                      # Codex keeps using its own login: nothing is copied
       supports_websockets = false                      # plain HTTPS POST /responses, which the guard can read

   Verified with codex 0.174: with a ChatGPT login a custom provider sends `POST <base_url>/responses` plus the
   ChatGPT-Account-Id header over HTTP (no WebSocket upgrade; the built-in provider would use a WebSocket, which
   the guard cannot scan), and with an API-key login it works against /openai/v1.
2. A custom `model_provider = "x"`: the single-line `base_url = "..."` inside `[model_providers.x]` is mapped through
   ctx.to_guard, replacing only that string. Anything we cannot edit line-exactly is reported as manual.

The guard's `chatgpt` route needs no key: Codex's own Authorization header is forwarded as it is.
"""
import json
import os
import re

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

NAME = "guarded"
MARK = "# llm-secret-guard"
BUILTIN_LOCAL = ("ollama", "lmstudio")


# a tiny TOML structure scanner ----------------------------------------------------------------------------
def scan(text):
    """Split a TOML text into lines with structure: [(line, kind)] where kind is 'header', 'key' or 'other'
    ('other' = blank, comment, or inside a multi-line string/array). Enough to find the top-level region and the
    tables without a TOML parser."""
    out = []
    ml = None            # open multi-line string delimiter
    depth = 0            # open [ or { of a multi-line value
    for line in text.splitlines(keepends=True):
        starts_in_value = ml is not None or depth > 0
        i, n = 0, len(line)
        while i < n:
            if ml:
                j = line.find(ml, i)
                if j < 0:
                    i = n
                else:
                    i, ml = j + 3, None
                continue
            c = line[i]
            if c == "#":
                break
            if c in "\"'":
                if line.startswith(c * 3, i):
                    ml, i = c * 3, i + 3
                    continue
                j = i + 1
                while j < n and line[j] != c:
                    j += 2 if (c == '"' and line[j] == "\\") else 1
                i = j + 1
                continue
            if c in "[{":
                depth += 1
            elif c in "]}":
                depth = max(0, depth - 1)
            i += 1
        s = line.lstrip()
        if starts_in_value or not s.strip() or s.startswith("#"):
            kind = "other"
        elif s.startswith("["):
            kind = "header"
            depth = 0   # a header line is balanced
        else:
            kind = "key"
        out.append((line, kind))
    return out


def header_name(line):
    """Dotted table name of '[a.b."c d"]' as a tuple of parts, or None for [[array tables]] / junk."""
    m = re.match(r'\s*\[\s*(?!\[)(.*?)\s*\]\s*(#.*)?$', line)
    if not m:
        return None
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'|([A-Za-z0-9_-]+)', m.group(1))
    return tuple(a or b or c for a, b, c in parts)


KEY_RE = r'^\s*{k}\s*=\s*'
STR_RE = r'(?P<q>["\'])(?P<v>[^"\'\\\n]*)(?P=q)'


def top_string(lines, key):
    """(index, value) of a single-line string key in the top-level region, or (None, None)."""
    for i, (line, kind) in enumerate(lines):
        if kind == "header":
            break
        if kind == "key":
            m = re.match(KEY_RE.format(k=re.escape(key)) + STR_RE + r'\s*(#.*)?\s*$', line)
            if m:
                return i, m.group("v")
    return None, None


def has_top_key(lines, key):
    for line, kind in lines:
        if kind == "header":
            return False
        if kind == "key" and re.match(r'^\s*"?' + re.escape(key) + r'"?\s*[=.]', line):
            return True
    return False


def table_span(lines, parts):
    """(start, end) line indexes of the table whose name is `parts` (header line to the next header), or None."""
    start = None
    for i, (line, kind) in enumerate(lines):
        if kind != "header":
            continue
        if start is not None:
            return start, i
        if header_name(line) == parts:
            start = i
    return (start, len(lines)) if start is not None else None


class Codex(Adapter):
    key = "codex"
    name = "Codex CLI"
    tested = "tested"
    binaries = ("codex",)
    config_dirs = (lambda c: CodexPaths.home(c),)

    def config_path(self, ctx):
        return os.path.join(CodexPaths.home(ctx), "config.toml")

    def manual_hint(self, ctx):
        return (f'add to {core.tilde(self.config_path(ctx))}, before the first [table]: model_provider = "{NAME}"\n'
                f'and at the end: [model_providers.{NAME}] with name = "{NAME}", base_url = "{ctx.base("chatgpt")}" '
                f'(ChatGPT login) or "{ctx.base("openai")}/v1" (API key), wire_api = "responses", '
                f'requires_openai_auth = true, supports_websockets = false')

    # login type: key names (and the non-secret auth_mode word) only --------------------------------------------
    def login(self, ctx, lines):
        """'chatgpt' or 'apikey' (or None if unknown), plus whether auth.json holds an API key entry."""
        path = os.path.join(CodexPaths.home(ctx), "auth.json")
        mode, has_key = None, False
        try:
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            d = None
        if isinstance(d, dict):
            am = d.get("auth_mode")
            if isinstance(am, str):
                mode = "chatgpt" if am.lower().startswith("chatgpt") else ("apikey" if am.lower() == "apikey" else None)
            if mode is None:
                mode = "chatgpt" if d.get("tokens") else ("apikey" if "OPENAI_API_KEY" in d else None)
            has_key = bool(d.get("OPENAI_API_KEY"))
        if mode is None:
            _, pref = top_string(lines, "preferred_auth_method")
            mode = {"chatgpt": "chatgpt", "apikey": "apikey"}.get(pref)
        return mode, has_key

    def provider_lines(self, ctx, mode, has_key):
        if mode == "chatgpt":
            base, auth = ctx.base("chatgpt"), ["requires_openai_auth = true"]
        elif not has_key and ctx.env.get("OPENAI_API_KEY") and mode != "apikey":
            base, auth = ctx.base("openai") + "/v1", ['env_key = "OPENAI_API_KEY"']
        else:
            base, auth = ctx.base("openai") + "/v1", ["requires_openai_auth = true"]
        return base, [f"[model_providers.{NAME}]", f'name = "{NAME}"', f'base_url = "{base}"',
                      'wire_api = "responses"', *auth, "supports_websockets = false"]

    # inspect --------------------------------------------------------------------------------------------------
    def inspect(self, ctx):
        path = self.config_path(ctx)
        raw = core.read(path)
        try:
            text = (raw or b"").decode("utf-8")
        except UnicodeDecodeError:
            raise core.ConfigError(f"{core.tilde(path)} is not UTF-8, so it is not rewritten")
        if raw:
            try:
                import tomllib  # Python 3.11+: only to check that we do not touch a broken file
                tomllib.loads(text)
            except ImportError:
                pass
            except Exception as e:
                raise core.ConfigError(f"{core.tilde(path)} is not valid TOML ({e}), so it is not rewritten")
        lines = scan(text)
        idx, cur = top_string(lines, "model_provider")
        if idx is None and has_top_key(lines, "model_provider"):
            return Result(self.name, MANUAL, detail="model_provider is set in a form setup cannot edit line-exactly",
                          manual=self.manual_hint(ctx))
        if cur in (None, "openai") and has_top_key(lines, "openai_base_url"):
            return Result(self.name, MANUAL, detail="openai_base_url is set (own OpenAI endpoint); setup does not replace it",
                          manual=self.manual_hint(ctx))
        if cur in (None, "openai"):
            return self.add_provider(ctx, path, text, lines, idx, cur)
        return self.map_custom(ctx, path, text, lines, cur)

    def add_provider(self, ctx, path, text, lines, idx, cur):
        span = table_span(lines, ("model_providers", NAME))
        if span:                                  # our table exists (older run, or the user's own): select it if it is guarded
            r = self.map_custom(ctx, path, text, lines, NAME)
            if r.state == GUARDED:
                return self.add_provider_select(ctx, path, text, lines, NAME, idx)
            return Result(self.name, MANUAL, detail=f"[model_providers.{NAME}] exists but does not point at the guard",
                          manual=self.manual_hint(ctx))
        for line, kind in lines:
            if kind == "header" and (header_name(line) or ()) == ("model_providers",):
                return Result(self.name, MANUAL, detail="[model_providers] is defined as one table; not edited",
                              manual=self.manual_hint(ctx))
        if has_top_key(lines, "model_providers"):
            return Result(self.name, MANUAL, detail="model_providers is defined inline; not edited", manual=self.manual_hint(ctx))
        mode, has_key = self.login(ctx, lines)
        base, table = self.provider_lines(ctx, mode, has_key)
        eol = "\r\n" if "\r\n" in text else "\n"
        out = [l for l, _ in lines]
        mp = f'model_provider = "{NAME}" {MARK}{eol}'
        if idx is not None:                       # model_provider = "openai": change that line only
            out[idx] = mp
        else:                                     # after the last top-level key line, before the first [table]
            first = next((i for i, (_, k) in enumerate(lines) if k == "header"), len(lines))
            at = first
            while at > 0 and not out[at - 1].strip():
                at -= 1
            if at and not out[at - 1].endswith(("\n", "\r")):
                out[at - 1] += eol
            out.insert(at, mp)
            if at + 1 < len(out) and out[at + 1].strip():
                out.insert(at + 1, eol)
        body = "".join(out)
        if body and not body.endswith("\n"):
            body += eol
        sep = "" if not body or body.endswith(eol + eol) else eol
        body += sep + f"{MARK}: send Codex requests through the local guard{eol}" + eol.join(table) + eol
        what = {"chatgpt": "ChatGPT login", "apikey": "API-key login"}.get(mode, "login type unknown, assuming an API key")
        return Result(self.name, CHANGE, detail=f"{what}; provider {NAME} -> {base}",
                      edits=[core.FileEdit(path, body.encode(), f'model_provider = "{NAME}"; [model_providers.{NAME}] base_url = {base}')])

    def map_custom(self, ctx, path, text, lines, name):
        span = table_span(lines, ("model_providers", name))
        if not span:
            if name in BUILTIN_LOCAL:
                return Result(self.name, LOCAL, detail=f"model_provider = {name} (a model on this machine)")
            return Result(self.name, MANUAL, detail=f'model_provider = "{name}" has no [model_providers.{name}] table here',
                          manual=self.manual_hint(ctx))
        a, b = span
        found = None
        for i in range(a + 1, b):
            line, kind = lines[i]
            if kind == "key" and re.match(KEY_RE.format(k="base_url"), line):
                m = re.match(r'^(?P<pre>\s*base_url\s*=\s*)' + STR_RE + r'(?P<post>\s*(#.*)?(\r?\n)?)$', line)
                found = (i, m)
                break
        if not found or not found[1]:
            return Result(self.name, MANUAL, detail=f"[model_providers.{name}] has no single-line base_url string",
                          manual=f"set base_url in [model_providers.{name}] to the guard URL for that provider "
                                 f"({ctx.base('openai')}/v1 for OpenAI, {ctx.base('anthropic')} for Anthropic, ...)")
        i, m = found
        cur = m.group("v")
        if ctx.is_guard_url(cur):
            return Result(self.name, GUARDED, detail=f"[model_providers.{name}] base_url = {cur}")
        if ctx.is_local_url(cur):
            return Result(self.name, LOCAL, detail=f"[model_providers.{name}] base_url = {cur}")
        new = ctx.to_guard(cur)
        if not new:
            return Result(self.name, MANUAL, detail=f"[model_providers.{name}] base_url = {cur} is not https; not changed",
                          manual=self.manual_hint(ctx))
        out = [l for l, _ in lines]
        out[i] = f'{m.group("pre")}{m.group("q")}{new}{m.group("q")}{m.group("post")}'
        return Result(self.name, CHANGE, detail=f"provider {name} via {cur}",
                      edits=[core.FileEdit(path, "".join(out).encode(), f"[model_providers.{name}] base_url = {new}")])

    def add_provider_select(self, ctx, path, text, lines, name, idx):
        eol = "\r\n" if "\r\n" in text else "\n"
        out = [l for l, _ in lines]
        mp = f'model_provider = "{name}" {MARK}{eol}'
        if idx is not None:
            out[idx] = mp
        else:
            first = next((i for i, (_, k) in enumerate(lines) if k == "header"), len(lines))
            at = first
            while at > 0 and not out[at - 1].strip():
                at -= 1
            out.insert(at, mp)
            if at + 1 < len(out) and out[at + 1].strip():
                out.insert(at + 1, eol)
        return Result(self.name, CHANGE, detail=f"select the existing guarded provider {name}",
                      edits=[core.FileEdit(path, "".join(out).encode(), f'model_provider = "{name}"')])


class CodexPaths:
    @staticmethod
    def home(ctx):
        return ctx.env.get("CODEX_HOME") or ctx.p(".codex")


ADAPTERS = [Codex()]
