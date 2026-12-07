"""Goose (Block): top-level keys in config.yaml, edited line by line (one line replaced, or lines appended).

Config file (etcetera "Block/goose"): ~/.config/goose/config.yaml on Linux and macOS ($XDG_CONFIG_HOME honoured),
%APPDATA%\\Block\\goose\\config\\config.yaml on Windows; $GOOSE_PATH_ROOT/config/config.yaml when GOOSE_PATH_ROOT is an
absolute path. Keys written (checked against goose 1.62 source, providers/openai_def.rs and anthropic_def.rs):
- GOOSE_PROVIDER: openai    -> OPENAI_HOST (scheme+host) and OPENAI_BASE_PATH (default v1/chat/completions).
  If the file has OPENAI_BASE_URL (it wins over OPENAI_HOST in the config), that value is rewritten instead.
- GOOSE_PROVIDER: anthropic -> ANTHROPIC_HOST (the path v1/messages is added by goose).
An OPENAI_HOST or ANTHROPIC_HOST variable in the shell still wins over the file (goose reads the env first).
Other providers are reported as manual. API keys live in the keyring or secrets.yaml and are never touched.
"""
import os
from urllib.parse import urlsplit

from .. import core
from ..core import CHANGE, GUARDED, LOCAL, MANUAL, Result
from ._base import Adapter
from .aider import _append, _find, _replace_line

CHAT = "/chat/completions"
DEFAULT_OPENAI_HOST = "https://api.openai.com"
DEFAULT_OPENAI_PATH = "v1/chat/completions"
DEFAULT_ANTHROPIC = "https://api.anthropic.com"


class Goose(Adapter):
    key = "goose"
    name = "Goose"
    tested = "tested"
    binaries = ("goose",)
    config_dirs = (lambda c: Goose.config_dir(c),)

    @staticmethod
    def config_dir(ctx):
        root = ctx.env.get("GOOSE_PATH_ROOT")
        if root and os.path.isabs(root):
            return os.path.join(root, "config")
        if ctx.system == "windows":
            return ctx.appdata("Block", "goose", "config")
        return ctx.xdg_config("goose")

    def path(self, ctx):
        return os.path.join(self.config_dir(ctx), "config.yaml")

    def manual_hint(self, ctx):
        return (f"in {core.tilde(self.path(ctx))} set OPENAI_HOST: {ctx.base()} and OPENAI_BASE_PATH: openai/v1/chat/completions "
                f"(provider openai), or ANTHROPIC_HOST: {ctx.base('anthropic')} (provider anthropic)")

    def inspect(self, ctx):
        path = self.path(ctx)
        raw = core.read(path)
        text = raw.decode("utf-8") if raw else ""
        prov = _find(text, "GOOSE_PROVIDER")
        if not prov or not prov[2]:
            return Result(self.name, MANUAL, detail=f"{core.tilde(path)} has no GOOSE_PROVIDER yet (run `goose configure` first)",
                          manual=self.manual_hint(ctx))
        provider = prov[2].lower()
        if provider == "ollama":
            return Result(self.name, LOCAL, detail="provider ollama (a model on this machine)")
        if provider == "anthropic":
            return self._anthropic(ctx, path, text)
        if provider == "openai":
            return self._openai(ctx, path, text)
        return Result(self.name, MANUAL, detail=f"provider {provider} is not covered by setup yet",
                      manual=f"{self.manual_hint(ctx)}; for other providers point their host setting at the guard route by hand")

    # ----------------------------------------------------------------------------------------------------
    def _plain(self, hit):
        return hit is not None and bool(hit[2]) and hit[2][0] not in "|>[{&*!"

    def _anthropic(self, ctx, path, text):
        hit = _find(text, "ANTHROPIC_HOST")
        if hit and not self._plain(hit):
            return Result(self.name, MANUAL, detail="ANTHROPIC_HOST is not a plain value", manual=self.manual_hint(ctx))
        cur = hit[2] if hit else None
        if cur and ctx.is_guard_url(cur):
            return Result(self.name, GUARDED, detail=f"{core.tilde(path)} ANTHROPIC_HOST = {cur}")
        if cur and ctx.is_local_url(cur):
            return Result(self.name, LOCAL, detail=f"ANTHROPIC_HOST = {cur}")
        src = cur or DEFAULT_ANTHROPIC
        new = ctx.to_guard(src)
        if not new:
            return Result(self.name, MANUAL, detail=f"ANTHROPIC_HOST = {src} is not https; not changed", manual=self.manual_hint(ctx))
        out = _replace_line(text, hit[0], f"{hit[1]}{hit[3]}{new}{hit[3]}{hit[4]}") if hit else _append(text, [f"ANTHROPIC_HOST: {new}"])
        return Result(self.name, CHANGE, detail="Anthropic API" + (f" via {src}" if cur else ""),
                      edits=[core.FileEdit(path, out.encode("utf-8"), f"ANTHROPIC_HOST = {new}")])

    def _openai(self, ctx, path, text):
        burl = _find(text, "OPENAI_BASE_URL")
        if burl and burl[2]:
            if not self._plain(burl):
                return Result(self.name, MANUAL, detail="OPENAI_BASE_URL is not a plain value", manual=self.manual_hint(ctx))
            cur = burl[2]
            if ctx.is_guard_url(cur):
                return Result(self.name, GUARDED, detail=f"{core.tilde(path)} OPENAI_BASE_URL = {cur}")
            if ctx.is_local_url(cur):
                return Result(self.name, LOCAL, detail=f"OPENAI_BASE_URL = {cur}")
            new = ctx.to_guard(cur)
            if not new:
                return Result(self.name, MANUAL, detail=f"OPENAI_BASE_URL = {cur} is not https; not changed", manual=self.manual_hint(ctx))
            out = _replace_line(text, burl[0], f"{burl[1]}{burl[3]}{new}{burl[3]}{burl[4]}")
            return Result(self.name, CHANGE, detail=f"OpenAI via {cur}",
                          edits=[core.FileEdit(path, out.encode("utf-8"), f"OPENAI_BASE_URL = {new}")])
        host, bp = _find(text, "OPENAI_HOST"), _find(text, "OPENAI_BASE_PATH")
        for h in (host, bp):
            if h and not self._plain(h):
                return Result(self.name, MANUAL, detail="OPENAI_HOST / OPENAI_BASE_PATH is not a plain value", manual=self.manual_hint(ctx))
        cur_host = host[2] if host else DEFAULT_OPENAI_HOST
        cur_path = bp[2] if bp else DEFAULT_OPENAI_PATH
        if ctx.is_guard_url(cur_host):
            return Result(self.name, GUARDED, detail=f"{core.tilde(path)} OPENAI_HOST = {cur_host}")
        if ctx.is_local_url(cur_host):
            return Result(self.name, LOCAL, detail=f"OPENAI_HOST = {cur_host}")
        combined = cur_host.rstrip("/") + "/" + cur_path.strip("/")
        if not combined.endswith(CHAT):
            return Result(self.name, MANUAL, detail=f"OPENAI_BASE_PATH {cur_path!r} does not end in chat/completions",
                          manual=self.manual_hint(ctx))
        g = ctx.to_guard(combined[:-len(CHAT)])
        if not g:
            return Result(self.name, MANUAL, detail=f"OPENAI_HOST = {cur_host} is not https; not changed", manual=self.manual_hint(ctx))
        u = urlsplit(g)
        new_host = f"{u.scheme}://{u.netloc}"
        new_path = (u.path.strip("/") + "/chat/completions").lstrip("/")
        out = text
        if host:
            out = _replace_line(out, host[0], f"{host[1]}{host[3]}{new_host}{host[3]}{host[4]}")
        if bp:
            bp2 = _find(out, "OPENAI_BASE_PATH")
            out = _replace_line(out, bp2[0], f"{bp2[1]}{bp2[3]}{new_path}{bp2[3]}{bp2[4]}")
        add = ([] if host else [f"OPENAI_HOST: {new_host}"]) + ([] if bp else [f"OPENAI_BASE_PATH: {new_path}"])
        if add:
            out = _append(out, add)
        return Result(self.name, CHANGE, detail="OpenAI" + (f" via {cur_host}" if host else ""),
                      edits=[core.FileEdit(path, out.encode("utf-8"), f"OPENAI_HOST = {new_host}, OPENAI_BASE_PATH = {new_path}")])


ADAPTERS = [Goose()]
