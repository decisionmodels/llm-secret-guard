"""Continue (VS Code / JetBrains extension and the `cn` CLI): `apiBase` on every model in ~/.continue/config.yaml
(new format) or ~/.continue/config.json (old format). CONTINUE_GLOBAL_DIR moves the folder; the same path is used on
Linux, macOS and Windows (%USERPROFILE%\\.continue).

YAML is edited line by line so that comments, quoting and key order stay as they are: an `apiBase:` line is replaced
or inserted right after the model's `provider:` line, at the indent of the model's keys. Only the plain layout that
Continue itself writes is edited (block list under a top-level `models:`, block mappings). Anchors and aliases,
flow style, tabs, several documents, or an `apiBase` that is a ${{ template }} make the file MANUAL.
"""
import json
import os
import re

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, ConfigError, Result
from ._base import Adapter

# provider -> apiBase Continue uses when none is set (Continue joins paths onto it, so it keeps a trailing slash)
DEFAULTS = {
    "openai": "https://api.openai.com/v1/",
    "anthropic": "https://api.anthropic.com/v1/",
    "openrouter": "https://openrouter.ai/api/v1/",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/",
}
LOCAL_PROVIDERS = ("ollama", "lmstudio", "llamafile", "llama.cpp", "llamacpp", "kobold", "text-gen-webui", "msty")

_KEY = re.compile(r"^([A-Za-z_][\w.-]*):(?:[ \t]+(.*?))?[ \t]*$")
_SCALAR = re.compile(r"""^(?:"([^"\\]*)"|'([^']*)'|([^\s#"'{\[&*!|>%@`][^#]*?))[ \t]*(?:[ \t]#.*)?$""")
_ALIAS = re.compile(r"(^|[\s:\[{,-])[&*][A-Za-z0-9_-]+|<<:")


class Unsafe(Exception):
    pass


def _scalar(rest):
    """(value, quote) of a one-line YAML scalar, or raise Unsafe."""
    m = _SCALAR.match(rest or "")
    if not m:
        raise Unsafe
    if m.group(1) is not None:
        return m.group(1), '"'
    if m.group(2) is not None:
        return m.group(2), "'"
    return m.group(3), ""


class Continue(Adapter):
    key = "continue"
    name = "Continue"
    tested = "tested"
    binaries = ("cn",)
    config_dirs = (lambda c: c.env.get("CONTINUE_GLOBAL_DIR") or c.p(".continue"),)

    def folder(self, ctx):
        return (ctx.env.get("CONTINUE_GLOBAL_DIR") or "").strip() or ctx.p(".continue")

    def manual_hint(self, ctx, detail=""):
        d = core.tilde(self.folder(ctx))
        return (f"{detail + '; ' if detail else ''}in {d}/config.yaml add under each model in `models:` the line "
                f"`apiBase: {ctx.base('openai/v1')}/` (openai), `{ctx.base('anthropic/v1')}/` (anthropic), "
                f"`{ctx.base('openrouter/v1')}/` (openrouter) or `{ctx.base('gemini/v1beta')}/` (gemini); "
                f"the trailing slash matters")

    # classification of one model -----------------------------------------------------------------------------
    def _plan(self, ctx, provider, cur):
        """('guarded'|'local'|'uncovered'|'set', new_url_or_None)."""
        if cur and ctx.is_guard_url(cur):
            return "guarded", None
        if cur and ctx.is_local_url(cur):
            return "local", None
        if not cur and provider in LOCAL_PROVIDERS:
            return "local", None
        src = cur or DEFAULTS.get(provider)
        if not src:
            return "uncovered", None
        new = ctx.to_guard(src)
        if not new:
            return "uncovered", None
        if (src.endswith("/") or not cur) and not new.endswith("/"):
            new += "/"
        return "set", new

    # YAML -------------------------------------------------------------------------------------------------------
    def _yaml(self, ctx, path, raw):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError(f"{core.tilde(path)} is not UTF-8")
        lines = text.splitlines(keepends=True)
        eol = "\r\n" if "\r\n" in text else "\n"
        body = [l.rstrip("\r\n") for l in lines]
        if any(re.match(r"(---|\.\.\.)", b) for b in body[1:]) or "\t" in "".join(b[:len(b) - len(b.lstrip())] for b in body):
            raise ConfigError(f"{core.tilde(path)} has several documents or tab indents, so it is not rewritten")
        starts = [i for i, b in enumerate(body) if re.match(r"models:", b)]
        if not starts:
            raise ConfigError(f"{core.tilde(path)} has no `models:` list")
        if len(starts) > 1 or not re.fullmatch(r"models:[ \t]*(#.*)?", body[starts[0]]):
            raise ConfigError(f"`models:` in {core.tilde(path)} is not a plain block list")
        s = starts[0] + 1
        e = len(body)
        for i in range(s, len(body)):
            b = body[i]
            if b.strip() and not b.lstrip().startswith("#") and not b[0].isspace() and not b.startswith("-"):
                e = i
                break
        block = range(s, e)
        if any(_ALIAS.search(re.sub(r"(^|\s)#.*$", "", body[i])) for i in block):
            raise ConfigError(f"{core.tilde(path)} uses YAML anchors or aliases in `models:`, so it is not rewritten")
        content = [i for i in block if body[i].strip() and not body[i].lstrip().startswith("#")]
        if not content:
            raise ConfigError(f"`models:` in {core.tilde(path)} is empty")
        m0 = re.match(r"^( *)-([ ]+|$)", body[content[0]])
        if not m0:
            raise ConfigError(f"`models:` in {core.tilde(path)} is not a plain block list")
        D = len(m0.group(1))
        item_re = re.compile(r"^ {%d}-(?: +|$)" % D)
        items = []   # (first line, last line exclusive)
        for i in content:
            if item_re.match(body[i]):
                items.append([i, None])
            elif len(body[i]) - len(body[i].lstrip()) <= D:
                raise ConfigError(f"`models:` in {core.tilde(path)} has an unexpected layout")
        for n, it in enumerate(items):
            it[1] = items[n + 1][0] if n + 1 < len(items) else e

        out = list(lines)
        inserts = []          # (line index to insert after, text)
        counts = {"guarded": [], "local": [], "uncovered": [], "set": []}
        for a, z in items:
            first = body[a]
            m = re.match(r"^( *-)( +)(.*)$", first)
            if m and m.group(3) and m.group(3)[0] in "{[\"'&*!|>":
                raise ConfigError(f"a model in {core.tilde(path)} uses flow style or an anchor")
            if m and m.group(3):
                K = len(m.group(1)) + len(m.group(2))
                virt = {a: " " * K + m.group(3)}
            else:
                nxt = [i for i in range(a + 1, z) if body[i].strip() and not body[i].lstrip().startswith("#")]
                if not nxt:
                    raise ConfigError(f"a model in {core.tilde(path)} is empty")
                K = len(body[nxt[0]]) - len(body[nxt[0]].lstrip())
                virt = {}
            keys = {}
            for i in range(a, z):
                b = virt.get(i, body[i])
                if len(b) - len(b.lstrip()) == K and b.strip() and not b.lstrip().startswith("#"):
                    km = _KEY.match(b.strip())
                    if not km:
                        raise ConfigError(f"a model in {core.tilde(path)} has a line setup does not understand: {b.strip()[:40]}")
                    keys.setdefault(km.group(1), (i, km.group(2)))
            prov = None
            if "provider" in keys:
                try:
                    prov = _scalar(keys["provider"][1])[0]
                except Unsafe:
                    prov = None
            cur = quote = None
            if "apiBase" in keys:
                try:
                    cur, quote = _scalar(keys["apiBase"][1])
                except Unsafe:
                    raise ConfigError(f"apiBase in {core.tilde(path)} is not a plain value, so it is not rewritten")
                if "${{" in cur:
                    raise ConfigError(f"apiBase in {core.tilde(path)} is a template, so it is not rewritten")
            if prov is None and cur is None:
                counts["uncovered"].append(keys.get("name") and _safe_name(keys["name"][1]) or "(unnamed)")
                continue
            kind, new = self._plan(ctx, prov, cur)
            label = _safe_name(keys["name"][1]) if "name" in keys else (prov or "?")
            counts[kind if kind != "uncovered" else "uncovered"].append(label)
            if kind != "set":
                continue
            if "apiBase" in keys:
                i = keys["apiBase"][0]
                line = body[i]
                mm = re.match(r"^(.*?\bapiBase:[ \t]+)(\"[^\"]*\"|'[^']*'|[^#]*?)([ \t]*(?:[ \t]#.*)?)$", line)
                if not mm:
                    raise ConfigError(f"apiBase in {core.tilde(path)} has an unusual layout")
                q = quote
                out[i] = f"{mm.group(1)}{q}{new}{q}{mm.group(3)}" + lines[i][len(body[i]):]
            else:
                pi = keys["provider"][0]
                if pi + 1 < z and body[pi + 1].strip() and len(body[pi + 1]) - len(body[pi + 1].lstrip()) > K:
                    raise ConfigError(f"provider in {core.tilde(path)} spans several lines")
                inserts.append((pi, " " * K + f"apiBase: {new}"))
        for pi, txt in sorted(inserts, reverse=True):
            if not out[pi].endswith(("\n", "\r\n")):
                out[pi] += eol
                tail = txt
            else:
                tail = txt + eol
            out.insert(pi + 1, tail)
        new_raw = "".join(out).encode("utf-8")
        return new_raw, counts

    # JSON -------------------------------------------------------------------------------------------------------
    def _json(self, ctx, path):
        d = core.load_json(path)
        raw = core.read(path) or b""
        counts = {"guarded": [], "local": [], "uncovered": [], "set": []}
        spots = []
        if isinstance(d.get("models"), list):
            spots += [m for m in d["models"] if isinstance(m, dict)]
        for k in ("tabAutocompleteModel", "embeddingsProvider", "reranker"):
            v = d.get(k)
            spots += [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict)]
        if not spots:
            raise ConfigError(f"{core.tilde(path)} has no models")
        for m in spots:
            label = str(m.get("title") or m.get("model") or m.get("name") or m.get("provider") or "?")
            cur = m.get("apiBase") if isinstance(m.get("apiBase"), str) else None
            kind, new = self._plan(ctx, m.get("provider"), cur)
            counts[kind].append(label)
            if kind == "set":
                m["apiBase"] = new
        indent = 2
        for line in raw.decode("utf-8", "replace").splitlines()[1:]:
            if line.strip() and line[0] in " \t":
                indent = "\t" if line[0] == "\t" else len(line) - len(line.lstrip(" "))
                break
        text = json.dumps(d, indent=indent, ensure_ascii=False) + ("\n" if raw.endswith(b"\n") or not raw else "")
        return text.encode(), counts

    # ------------------------------------------------------------------------------------------------------------
    def inspect(self, ctx):
        base = self.folder(ctx)
        ypath, jpath = os.path.join(base, "config.yaml"), os.path.join(base, "config.json")
        yraw = core.read(ypath) if core.read(ypath) is not None else core.read(os.path.join(base, "config.yml"))
        if yraw is not None:
            path = ypath if core.read(ypath) is not None else os.path.join(base, "config.yml")
            new, counts = self._yaml(ctx, path, yraw)
            old = yraw
        elif core.read(jpath) is not None:
            path = jpath
            old = core.read(jpath)
            new, counts = self._json(ctx, path)
        else:
            return Result(self.name, MANUAL, detail=f"no {core.tilde(base)}/config.yaml yet",
                          manual=self.manual_hint(ctx, "create the config in Continue first"))
        n_set, n_unc = len(counts["set"]), len(counts["uncovered"])
        note = f"; not covered (provider unknown or hub model): {', '.join(counts['uncovered'])}" if n_unc else ""
        if n_set:
            return Result(self.name, CHANGE, detail=f"{core.tilde(path)}: {n_set} model(s){note}",
                          edits=[core.FileEdit(path, new, f"apiBase on {n_set} model(s): {', '.join(counts['set'])}")])
        if n_unc:
            return Result(self.name, MANUAL, detail=f"model(s) setup cannot guard: {', '.join(counts['uncovered'])}",
                          manual=self.manual_hint(ctx, f"for {', '.join(counts['uncovered'])}, set apiBase to the provider route"))
        if counts["guarded"]:
            return Result(self.name, GUARDED, detail=f"{core.tilde(path)}: apiBase on {len(counts['guarded'])} model(s)")
        return Result(self.name, LOCAL, detail="models run on this machine")


def _safe_name(rest):
    try:
        return _scalar(rest)[0]
    except Unsafe:
        return "(model)"


ADAPTERS = [Continue()]
