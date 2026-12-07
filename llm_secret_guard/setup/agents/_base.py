from __future__ import annotations

import os

from .. import core
from ..core import CANNOT, Result


class Adapter:
    key = ""
    name = ""
    tested = "untested"          # "tested" once a real client run through setup passed (see README table)
    binaries: tuple = ()
    config_dirs: tuple = ()       # callables ctx -> path

    def detect(self, ctx):
        if any(ctx.which(b) for b in self.binaries):
            return True
        return any(os.path.exists(d(ctx)) for d in self.config_dirs)

    def inspect(self, ctx):  # pragma: no cover - abstract
        raise NotImplementedError

    def manual_hint(self, ctx):
        return ""


class Hosted(Adapter):
    """A tool whose model requests come from the vendor's servers: a local proxy cannot see them."""
    why = "requests are made by the vendor's servers, not by this machine"

    def __init__(self, key, name, binaries=(), config_dirs=(), why=None):
        self.key, self.name, self.binaries, self.config_dirs = key, name, binaries, config_dirs
        if why:
            self.why = why

    def inspect(self, ctx):
        return Result(self.name, CANNOT, detail=self.why)
