"""Aider: `openai-api-base` in ~/.aider.conf.yml (a flat YAML file), plus `set-env: ANTHROPIC_API_BASE=...` when the
file shows that Anthropic models are used. Aider copies `openai-api-base` into OPENAI_API_BASE and `set-env` entries
into the environment before litellm reads them, so no shell variable is needed.

The file is edited line by line: one existing line is replaced, or lines are appended; nothing else is reformatted.
(Aider also reads ./.aider.conf.yml and <git root>/.aider.conf.yml; those are project files and are not touched.)
"""
import re

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter

KEY = "openai-api-base"
ANTH_VAR = "ANTHROPIC_API_BASE"
DEFAULT_OPENAI = "https://api.openai.com/v1"
DEFAULT_ANTHROPIC = "https://api.anthropic.com"
_ANTHROPIC_HINT = re.compile(r"^(anthropic-api-key|anthropic[-_]api[-_]key)\s*:|"
                             r"^(model|weak-model|editor-model|sonnet|opus|haiku|architect)\s*:.*(claude|sonnet|opus|haiku|anthropic/)|"
                             r"^(sonnet|opus|haiku)\s*:\s*(true|yes)", re.I | re.M)


def _split_value(rest):
    """'"v" # c' -> ('v', quote, tail)."""
    rest = rest.strip("\r")
    if rest[:1] in ('"', "'"):
        q = rest[0]
        end = rest.find(q, 1)
        if end > 0:
            return rest[1:end], q, rest[end + 1:]
    m = re.search(r"\s+#", rest)
    if m:
        return rest[:m.start()].strip(), "", rest[m.start():]
    return rest.strip(), "", ""


def _find(text, key):
    """(line index, prefix, value, quote, tail) of the last top-level `key: value` line, or None."""
    hit = None
    for i, line in enumerate(text.split("\n")):
        m = re.match(r"^(" + re.escape(key) + r"[ \t]*:[ \t]*)(.*)$", line)
        if m:
            v, q, tail = _split_value(m.group(2))
            hit = (i, m.group(1), v, q, tail)
    return hit


def _replace_line(text, i, new_line):
    lines = text.split("\n")
    cr = "\r" if lines[i].endswith("\r") else ""
    lines[i] = new_line + cr
    return "\n".join(lines)


def _append(text, lines):
    nl = "\r\n" if "\r\n" in text else "\n"
    if text and not text.endswith("\n"):
        text += nl
    return text + "".join(l + nl for l in lines)


class Aider(Adapter):
    key = "aider"
    name = "Aider"
    tested = "tested"
    binaries = ("aider",)
    config_dirs = (lambda c: c.p(".aider.conf.yml"), lambda c: c.p(".aider"))

    def path(self, ctx):
        return ctx.p(".aider.conf.yml")

    def manual_hint(self, ctx):
        return f"add to {core.tilde(self.path(ctx))}:  {KEY}: {ctx.base('openai/v1')}"

    def inspect(self, ctx):
        path = self.path(ctx)
        raw = core.read(path)
        text = raw.decode("utf-8") if raw else ""
        edits_text = text
        notes, summary = [], []

        # --- OpenAI-compatible endpoint ---------------------------------------------------------------
        hit = _find(text, KEY)
        shell = ctx.env.get("OPENAI_API_BASE")
        if hit and (not hit[2] or hit[2][0] in "|>[{&*!"):
            return Result(self.name, MANUAL, detail=f"{KEY} in {core.tilde(path)} is not a plain value",
                          manual=self.manual_hint(ctx))
        cur = hit[2] if hit else None
        guarded = False
        if cur and ctx.is_guard_url(cur):
            guarded = True
        elif cur and ctx.is_local_url(cur):
            return Result(self.name, LOCAL, detail=f"{KEY} = {cur}")
        else:
            src = cur or shell or DEFAULT_OPENAI
            if not cur and shell and ctx.is_local_url(shell):
                return Result(self.name, LOCAL, detail=f"OPENAI_API_BASE in your shell = {shell}")
            new = ctx.to_guard(src)
            if not new:
                return Result(self.name, MANUAL, detail=f"{KEY} = {src} is not https; not changed",
                              manual=self.manual_hint(ctx))
            if hit:
                i, prefix, _, q, tail = hit
                edits_text = _replace_line(edits_text, i, f"{prefix}{q}{new}{q}{tail}")
            else:
                edits_text = _append(edits_text, [f"{KEY}: {new}"])
            summary.append(f"{KEY} = {new}")
            notes.append("OpenAI" + (f" via {src}" if src != DEFAULT_OPENAI else ""))

        # --- Anthropic: only when the config file shows Anthropic use ---------------------------------
        anth_used = bool(_ANTHROPIC_HINT.search(text)) or ANTH_VAR in text or bool(ctx.env.get("ANTHROPIC_API_KEY"))
        anth_guarded = False
        if anth_used:
            ent = re.search(r"^([ \t]*-[ \t]*[\"']?)" + ANTH_VAR + r"=([^\"'\s#]*)([\"']?.*)$", edits_text, re.M)
            if ent:
                cur_a = ent.group(2)
                if ctx.is_guard_url(cur_a):
                    anth_guarded = True
                else:
                    new_a = None if ctx.is_local_url(cur_a) else ctx.to_guard(cur_a)
                    if new_a:
                        edits_text = edits_text[:ent.start(2)] + new_a + edits_text[ent.end(2):]
                        summary.append(f"set-env {ANTH_VAR} = {new_a}")
                        notes.append("Anthropic")
            elif not _find(edits_text, "set-env"):
                base = ctx.env.get(ANTH_VAR) or DEFAULT_ANTHROPIC
                new_a = None if ctx.is_local_url(base) else ctx.to_guard(base)
                if new_a:
                    edits_text = _append(edits_text, ["set-env:", f"  - {ANTH_VAR}={new_a}"])
                    summary.append(f"set-env {ANTH_VAR} = {new_a}")
                    notes.append("Anthropic")
            else:
                h = _find(edits_text, "set-env")
                lines = edits_text.split("\n")
                nxt = lines[h[0] + 1] if h[0] + 1 < len(lines) else ""
                m = re.match(r"^([ \t]+)-[ \t]", nxt)
                if not h[2] and m:        # block list: add one item right below `set-env:`
                    new_a = ctx.to_guard(ctx.env.get(ANTH_VAR) or DEFAULT_ANTHROPIC)
                    cr = "\r" if lines[h[0]].endswith("\r") else ""
                    lines.insert(h[0] + 1, f"{m.group(1)}- {ANTH_VAR}={new_a}{cr}")
                    edits_text = "\n".join(lines)
                    summary.append(f"set-env {ANTH_VAR} = {new_a}")
                    notes.append("Anthropic")
                else:
                    notes.append(f"set-env in your file is written in a form setup does not edit: add {ANTH_VAR}={ctx.base('anthropic')}")

        if edits_text == text:
            if guarded or anth_guarded:
                return Result(self.name, GUARDED, detail=f"{core.tilde(path)} {KEY} = {cur}")
            return Result(self.name, MANUAL, detail="; ".join(notes) or "nothing to change", manual=self.manual_hint(ctx))
        return Result(self.name, CHANGE, detail=" + ".join(n for n in notes if not n.startswith("set-env")) or "OpenAI",
                      edits=[core.FileEdit(path, edits_text.encode("utf-8"), "; ".join(summary))])


ADAPTERS = [Aider()]
