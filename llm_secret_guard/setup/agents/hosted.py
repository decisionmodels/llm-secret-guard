"""Tools that cannot be guarded by a local proxy. Listed so that status and setup say so plainly."""
import glob
import os

from ._base import Hosted


def _vscode_ext(prefix):
    def f(ctx):
        hits = []
        for root in (ctx.p(".vscode", "extensions"), ctx.p(".vscode-server", "extensions"), ctx.p(".cursor", "extensions")):
            hits += glob.glob(os.path.join(root, prefix + "*"))
        return hits[0] if hits else os.path.join(ctx.home, ".nonexistent-" + prefix)
    return f


ADAPTERS = [
    Hosted("cursor", "Cursor", binaries=("cursor", "cursor-agent"), config_dirs=(lambda c: c.p(".cursor"),)),
    Hosted("windsurf", "Windsurf", binaries=("windsurf",), config_dirs=(lambda c: c.p(".windsurf"), lambda c: c.p(".codeium", "windsurf"))),
    Hosted("copilot-editor", "GitHub Copilot in the editor", config_dirs=(_vscode_ext("github.copilot"),),
           why="hosted Copilot models are called by GitHub's servers (only Copilot CLI with your own key can be guarded)"),
    Hosted("amp", "Amp", binaries=("amp",), config_dirs=(lambda c: c.xdg_config("amp"),),
           why="Amp sends model requests through ampcode.com, so a local address cannot be set"),
]
