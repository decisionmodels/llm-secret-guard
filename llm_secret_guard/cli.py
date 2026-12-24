"""llm-secret-guard command line.

  llm-secret-guard run [--mode observe|block|redact|ask] [--port 8787] [--model DIR]   start the local proxy
  llm-secret-guard fetch-model [--url BASE] [--from DIR] [--force]   install the model files (SHA-256 verified)
  llm-secret-guard env [--port 8787]                     print the lines that point each agent at the guard
  llm-secret-guard scan FILE...                          scan files locally (prints class and line, never values)
  llm-secret-guard allow FINGERPRINT [NOTE]              stop flagging one value (salted fingerprint from a block message)
  llm-secret-guard log [-n 20]                           show recent decisions (the log never holds values)
  llm-secret-guard setup [--dry-run] [--undo]            point installed coding agents at the guard (backup + undo)
  llm-secret-guard status [--all]                        which agents are guarded, not guarded, cannot be guarded
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import deque

from . import detect, proxy, scan
from . import setup as agent_setup
from .model import FetchError, Scorer, fetch_model, load_manifest


def default_model():
    return os.path.join(proxy.CONF_DIR, "model")


def cmd_env(a):
    p = a.port
    print(f"""# `secret-guard setup` writes these settings for you (with backups; --undo restores). By hand:
# Claude Code (API key or Claude subscription login):
export ANTHROPIC_BASE_URL=http://127.0.0.1:{p}/anthropic
# Codex CLI (~/.codex/config.toml; documented to keep the ChatGPT login working, untested here;
#   WebSocket transport is not passed through by this proxy):
#   model_provider = "guarded"
#   [model_providers.guarded]
#   name = "OpenAI via llm-secret-guard"
#   base_url = "http://127.0.0.1:{p}/chatgpt"      # ChatGPT login; API key users: http://127.0.0.1:{p}/openai/v1
#   wire_api = "responses"
#   requires_openai_auth = true
# OpenCode (tested) / Kilo (untested) (opencode.json, per provider):  "options": {{"baseURL": "http://127.0.0.1:{p}/openai/v1"}}
# Aider (untested): export OPENAI_API_BASE=http://127.0.0.1:{p}/openai/v1
# Gemini CLI (API key mode, untested): export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:{p}/gemini
# Any OpenAI-compatible provider: llm-secret-guard run --upstream name=https://host/base  ->  http://127.0.0.1:{p}/u/name/...""")


def cmd_scan(a):
    dm = default_model()
    model = a.model or (dm if os.path.exists(os.path.join(dm, "model.onnx")) else None)
    sc = scan.Scanner(Scorer(model) if model else None, threshold=a.threshold, salt=proxy.load_salt(), allow_fps=proxy.load_allow())
    n = 0
    err = False
    for path in a.files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as e:
            print(f"{path}: {e}", file=sys.stderr)
            err = True
            continue
        try:
            hits = sc._scan_text(text)
        except detect.TooManyCandidatesError as e:
            print(f"{path}: scanner error: {e}", file=sys.stderr)
            err = True
            continue
        for (s, e, cls, p, rules, fp, meta) in hits:
            if fp in sc.allow:
                continue
            line = text.count("\n", 0, s) + 1
            print(f"{path}:{line}: {cls} {('key ' + meta[0] + ' ') if meta[0] else ''}(score {p:.2f}, {meta[1]}, fp {fp})")
            n += 1
    sys.exit(2 if err else (1 if n else 0))


def cmd_fetch_model(a):
    try:
        manifest = load_manifest(a.manifest)
        done = fetch_model(default_model(), manifest, url=a.url, from_dir=a.from_dir, force=a.force,
                           log=lambda m: print(m, file=sys.stderr))
    except FetchError as e:
        sys.exit(f"llm-secret-guard fetch-model: {e}")
    except (OSError, ValueError) as e:
        sys.exit(f"llm-secret-guard fetch-model: {type(e).__name__}: {e}")
    print(f"model {manifest.get('version')} installed in {default_model()} ({', '.join(done)})")


def cmd_allow(a):
    fp = a.fp.strip().lower()
    if not proxy.FP_RE.fullmatch(fp):
        sys.exit("fingerprint must be 12 hex characters (as printed in the block message)")
    note = re.sub(r"[^\S ]+|[\x00-\x1f\x7f]", " ", " ".join(a.note))  # one line, no control characters
    note = " ".join(note.split())[:200]
    proxy.private_conf_dir()
    with scan.open_private(os.path.join(proxy.CONF_DIR, "allow.txt")) as f:
        f.write(f"{fp} {note}".rstrip() + "\n")
    print(f"allowed {fp} (restart the guard to apply)")


def cmd_log(a):
    p = os.path.join(proxy.CONF_DIR, "guard.log.jsonl")
    if not os.path.exists(p):
        print("no log yet")
        return
    with open(p, encoding="utf-8", errors="replace") as fh:
        tail = deque(fh, maxlen=max(a.n, 1))
    for line in tail:
        try:
            d = json.loads(line)
            f = ", ".join(f"{x['class']}@{x['location']}" for x in d.get("findings", []))
            print(f"{d['ts']} {d.get('action', d.get('msg')):9} {d.get('guard_ms', '')}ms {d.get('upstream', '')}{d.get('path', '')} {f}")
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # truncated or foreign line


def main():
    ap = argparse.ArgumentParser(prog="llm-secret-guard", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", add_help=False)
    e = sub.add_parser("env")
    e.add_argument("--port", type=int, default=8787)
    s = sub.add_parser("scan")
    s.add_argument("files", nargs="+")
    s.add_argument("--model")
    s.add_argument("--threshold", type=float, default=0.5)
    al = sub.add_parser("allow")
    al.add_argument("fp")
    al.add_argument("note", nargs="*")
    fm = sub.add_parser("fetch-model", help="install the model files into the config directory, verified by SHA-256")
    fm.add_argument("--url", help="base URL holding the files (https://...); default: the location in the package manifest")
    fm.add_argument("--from", dest="from_dir", metavar="DIR", help="install from a local directory instead of downloading")
    fm.add_argument("--force", action="store_true", help="replace files that are already installed")
    fm.add_argument("--manifest", help="use this manifest file instead of the one shipped in the package")
    lg = sub.add_parser("log")
    lg.add_argument("-n", type=int, default=20)
    extra_cmds = agent_setup.add_parsers(sub)
    if len(sys.argv) > 1 and sys.argv[1] == "run":
        argv = agent_setup.core.run_args_from_config(sys.argv[2:])
        if not any(x == "--model" or x.startswith("--model=") for x in argv) and os.path.exists(os.path.join(default_model(), "model.onnx")):
            argv += ["--model", default_model()]
        return proxy.main(argv)
    a = ap.parse_args()
    {"env": cmd_env, "scan": cmd_scan, "allow": cmd_allow, "log": cmd_log, "fetch-model": cmd_fetch_model, **extra_cmds}[a.cmd](a)


if __name__ == "__main__":
    main()
