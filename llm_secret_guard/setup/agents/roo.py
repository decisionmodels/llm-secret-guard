"""Roo Code (VS Code extension, also in Cursor, Windsurf, VSCodium): manual step, no file is edited.

Roo keeps its API provider profiles in VS Code's extension state and secret storage, not in a config file, so setup
cannot change them. Roo does have a VS Code setting `roo-cline.autoImportSettingsPath` that imports an exported
settings file at start-up (merging into the existing profiles). That route is deliberately NOT used: the file has
to carry the profile's API key in plain text, and the setting lives in VS Code's JSONC settings.json. Setup would
have to write a copy of a secret and re-import it at every start, which breaks the rule that setup never moves a key.
"""
import glob
import os

from ..core import MANUAL, Result
from ._base import Adapter

PREFIX = "rooveterinaryinc.roo-cline"
ROOTS = (".vscode", ".vscode-server", ".vscode-insiders", ".vscode-oss", ".cursor", ".cursor-server", ".windsurf", ".windsurf-server")


def extension_dirs(ctx):
    hits = []
    for r in ROOTS:
        hits += glob.glob(os.path.join(ctx.p(r, "extensions"), PREFIX + "*"))
    return sorted(hits)


class RooCode(Adapter):
    key = "roo"
    name = "Roo Code"
    config_dirs = (lambda c: (extension_dirs(c) or [os.path.join(c.home, ".nonexistent-roo")])[0],)

    def manual_hint(self, ctx):
        return (f"in Roo Code open Settings, API Provider, pick your provider, tick 'Use custom base URL' and enter "
                f"{ctx.base('openai/v1')} (OpenAI or OpenAI Compatible) or {ctx.base('anthropic')} (Anthropic); "
                f"for OpenRouter use {ctx.base('openrouter/v1')}")

    def inspect(self, ctx):
        n = len(extension_dirs(ctx))
        return Result(self.name, MANUAL, detail="provider profiles live in VS Code's extension state, not in a file"
                      + (f" ({n} install{'s' if n != 1 else ''} found)" if n else ""), manual=self.manual_hint(ctx))


ADAPTERS = [RooCode()]
