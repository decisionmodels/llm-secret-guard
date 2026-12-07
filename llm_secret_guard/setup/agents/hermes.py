"""Hermes agent: `model.base_url` in $HERMES_HOME/config.yaml (default ~/.hermes/config.yaml; on Windows
%LOCALAPPDATA%\\hermes). Hermes honours model.base_url for the provider named in model.provider (custom,
openrouter, anthropic, openai-codex and the API-key providers). The YAML is edited line by line inside the
`model:` block, so comments, quoting and every other line stay byte for byte."""
import os
import re

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

# provider -> base URL Hermes uses when model.base_url is absent (only these can be mapped without a base_url)
DEFAULTS = {
    "openrouter": "https://openrouter.ai/api/v1",
    "anthropic": "https://api.anthropic.com",
    "openai-codex": "https://chatgpt.com/backend-api/codex",
}
# providers that read model.base_url as the endpoint itself
OPEN = ("", "auto", "custom")

_MODEL = re.compile(r"^model\s*:\s*(#.*)?$")
_KEY = re.compile(r"^(?P<ind>[ ]+)(?P<k>[A-Za-z_][\w-]*)\s*:(?P<rest>.*)$")


class _Bad(Exception):
    pass


def _scalar(rest):
    """(value, quote, comment_start) of the text after `key:`; raises _Bad for anything but a plain scalar."""
    s = rest.strip()
    if not s or s.startswith("#"):
        return "", "", None
    if s[0] in "|>&*{[!%@`":
        raise _Bad("model block uses YAML features (anchors, flow or block scalars) that are not edited automatically")
    if s[0] in "\"'":
        q = s[0]
        end = s.find(q, 1)
        if end < 0:
            raise _Bad("unterminated quote in model block")
        return s[1:end], q, None
    m = re.match(r"(.*?)(\s+#.*)?$", s)
    return m.group(1).strip(), "", None


def _find_block(lines):
    """(start, end, indent, keys) of the top-level `model:` mapping; keys: name -> [line index]."""
    start = None
    for i, ln in enumerate(lines):
        if _MODEL.match(ln.rstrip("\r\n")):
            if start is not None:
                raise _Bad("model: appears twice")
            start = i
        elif start is None and re.match(r"^model\s*:\s*\S", ln) and not ln.lstrip().startswith("#"):
            raise _Bad("`model:` is a plain value, not a block with provider and base_url")
    if start is None:
        return None
    end, ind, keys = start + 1, None, {}
    for i in range(start + 1, len(lines)):
        t = lines[i].rstrip("\r\n")
        if not t.strip() or t.lstrip().startswith("#"):
            continue
        if not t.startswith((" ", "\t")):
            break
        end = i + 1
        if "\t" in t[: len(t) - len(t.lstrip())]:
            raise _Bad("tab indentation in model block")
        m = _KEY.match(t)
        if not m:
            continue
        if ind is None:
            ind = m.group("ind")
        if m.group("ind") == ind:
            keys.setdefault(m.group("k"), []).append(i)
    if ind is None:
        raise _Bad("model: block is empty")
    return start, end, ind, keys


def _named_providers(lines):
    """Names the user defined under `providers:` / `custom_providers:` (these carry their own base_url)."""
    names, mode, child = set(), None, None
    for ln in lines:
        t = ln.rstrip("\r\n")
        if not t.strip() or t.lstrip().startswith("#"):
            continue
        if not t.startswith((" ", "\t", "-")):
            mode = t.split(":")[0] if t.split(":")[0] in ("providers", "custom_providers") else None
            child = None
            continue
        if mode == "providers":
            ind = len(t) - len(t.lstrip())
            child = ind if child is None else child
            m = _KEY.match(t)
            if m and len(m.group("ind")) == child:
                names.add(m.group("k").lower())
        elif mode == "custom_providers":
            m = re.match(r"^\s*-?\s*name\s*:\s*['\"]?([^'\"#]+?)['\"]?\s*(#.*)?$", t)
            if m:
                names.add(re.sub(r"[\s_]+", "-", m.group(1).strip().lower()))
    return names


class Hermes(Adapter):
    key = "hermes"
    name = "Hermes agent"
    tested = "tested"
    binaries = ("hermes",)

    def home(self, ctx):
        h = ctx.env.get("HERMES_HOME", "").strip()
        if h:
            return os.path.expanduser(h)
        if ctx.system == "windows":
            return os.path.join(ctx.env.get("LOCALAPPDATA") or ctx.p("AppData", "Local"), "hermes")
        return ctx.p(".hermes")

    def config_path(self, ctx):
        return os.path.join(self.home(ctx), "config.yaml")

    def detect(self, ctx):
        return bool(ctx.which("hermes")) or os.path.isdir(self.home(ctx))

    def manual_hint(self, ctx):
        return (f"in {core.tilde(self.config_path(ctx))} set, inside the model: block, base_url: <your provider's URL with "
                f"https://... replaced by {ctx.base()}/<route>> (for provider openrouter: {ctx.base('openrouter')}/v1, "
                f"anthropic: {ctx.base('anthropic')}, custom OpenAI-compatible: {ctx.base('openai')}/v1)")

    def _has_openrouter_key(self, ctx):
        if ctx.env.get("OPENROUTER_API_KEY"):
            return True
        raw = core.read(os.path.join(self.home(ctx), ".env")) or b""
        return bool(re.search(rb"^\s*(export\s+)?OPENROUTER_API_KEY\s*=\s*[^\s#]", raw, re.M))

    def inspect(self, ctx):
        path = self.config_path(ctx)
        raw = core.read(path)
        if raw is None:
            return Result(self.name, MANUAL, detail=f"{core.tilde(path)} not found; run `hermes setup` first, then run this again",
                          manual=self.manual_hint(ctx))
        text = raw.decode("utf-8-sig", errors="replace")
        lines = text.splitlines(keepends=True)
        try:
            blk = _find_block(lines)
            if blk is None:
                return Result(self.name, MANUAL, detail=f"no model: block in {core.tilde(path)}", manual=self.manual_hint(ctx))
            start, end, ind, keys = blk
            if any(len(v) > 1 for k, v in keys.items() if k in ("provider", "base_url")):
                raise _Bad("provider or base_url is set twice in the model block")
            prov = cur = ""
            pq = bq = ""
            if "provider" in keys:
                prov, pq, _ = _scalar(_KEY.match(lines[keys["provider"][0]].rstrip("\r\n")).group("rest"))
            if "base_url" in keys:
                cur, bq, _ = _scalar(_KEY.match(lines[keys["base_url"][0]].rstrip("\r\n")).group("rest"))
        except _Bad as e:
            return Result(self.name, MANUAL, detail=f"{core.tilde(path)}: {e}", manual=self.manual_hint(ctx))
        prov = prov.strip().lower()
        if cur and ctx.is_guard_url(cur):
            return Result(self.name, GUARDED, detail=f"{core.tilde(path)} model.base_url = {cur}")
        if cur and ctx.is_local_url(cur):
            return Result(self.name, LOCAL, detail=f"model.base_url = {cur}")
        if prov in _named_providers(lines):
            return Result(self.name, MANUAL, detail=f"provider {prov!r} is defined in the providers section with its own base_url",
                          manual=f"in {core.tilde(path)} set that provider's base_url to its guard URL (see `llm-secret-guard setup --help`)")
        if not cur and prov not in DEFAULTS:
            return Result(self.name, MANUAL, detail=f"provider {prov or '(unset)'!r} has no base_url in model: and no known default",
                          manual=self.manual_hint(ctx))
        if prov == "openrouter" and not self._has_openrouter_key(ctx):
            return Result(self.name, MANUAL, manual=self.manual_hint(ctx),
                          detail="provider openrouter without OPENROUTER_API_KEY in the environment or .env: a custom base_url "
                                 "makes Hermes ignore its stored credential pool, so the key would be lost")
        new = ctx.to_guard(cur or DEFAULTS[prov])
        if not new:
            return Result(self.name, MANUAL, detail=f"model.base_url = {cur} is not https; not changed", manual=self.manual_hint(ctx))
        eol = "\r\n" if "\r\n" in text else "\n"
        q = bq
        val = f"{q}{new}{q}"
        out = list(lines)
        if "base_url" in keys:
            i = keys["base_url"][0]
            ln = lines[i]
            body, nl = ln.rstrip("\r\n"), ln[len(ln.rstrip("\r\n")):]
            m = _KEY.match(body)
            rest = m.group("rest")
            lead = re.match(r"\s*", rest).group(0) or " "
            tail = ""
            s = rest.strip()
            if s[:1] in "\"'":
                tail = s[s.find(s[0], 1) + 1:]
            else:
                mc = re.match(r"(.*?)(\s+#.*)?$", s)
                tail = mc.group(2) or ""
            out[i] = f"{m.group('ind')}{m.group('k')}:{lead}{val}{tail}{nl}"
        else:
            after = keys["provider"][0] if "provider" in keys else max(max(v) for v in keys.values())
            j = after + 1
            while j < end and lines[j].startswith(ind + " "):   # continuation lines of that key's value
                j += 1
            if not lines[j - 1].endswith(("\n", "\r")):
                out[j - 1] = lines[j - 1] + eol
            out.insert(j, f"{ind}base_url: {val}{eol}")
        data = "".join(out).encode("utf-8")
        if raw.startswith(b"\xef\xbb\xbf"):
            data = b"\xef\xbb\xbf" + data
        what = f"{prov or 'default provider'}" + (f" via {cur}" if cur else "")
        return Result(self.name, CHANGE, detail=what, edits=[core.FileEdit(path, data, f"model.base_url = {new}")])


ADAPTERS = [Hermes()]
