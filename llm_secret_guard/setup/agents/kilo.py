"""Kilo Code CLI: same config schema as OpenCode (it is a fork), in ~/.config/kilo/kilo.json(c).

Kilo reads kilo.jsonc, kilo.json, opencode.jsonc and opencode.json from its config directory; KILO_CONFIG_DIR adds a
directory and KILO_CONFIG one more file. New providers go into kilo.json (or the existing kilo.jsonc). The
logic lives in opencode.py (`OpenCodeFamily`)."""
import os

from .opencode import OpenCodeFamily


class Kilo(OpenCodeFamily):
    key = "kilo"
    name = "Kilo Code CLI"
    binaries = ("kilo", "kilocode")
    env_prefix = "KILO"
    dirname = "kilo"
    stems = ("kilo", "opencode")
    write_stem = "kilo"
    legacy = ()
    tested = "tested"


ADAPTERS = [Kilo()]
