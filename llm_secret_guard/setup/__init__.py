"""`llm-secret-guard setup` and `llm-secret-guard status`.

setup finds the coding agents installed for this user, shows what it will change, and on confirmation points each
one at the local guard (base URL or provider setting), with a byte-exact backup of every file it touches. It also
writes the guard's own config and, where the system supports it, a login service that keeps the guard running.
`setup --undo` puts every file back. status lists which agents are guarded, which are not, and which cannot be.
"""
from __future__ import annotations

import importlib
import json
import os
import pkgutil
import sys
import time

from .. import proxy
from . import core
from .core import ABSENT, CANNOT, CHANGE, GUARDED, LOCAL, MANUAL, Ctx, Result

LIMITS = """\
Only requests that go through the guard are checked. It cannot see:
  - tools whose model requests are made by the vendor's servers: Cursor, Windsurf, GitHub Copilot's hosted
    models in the editor, hosted Zed models, Amp, chat apps in the browser;
  - an agent's own login, telemetry or update calls, and anything an agent sends with curl, git or other tools.
Agents started before setup keep their old settings until you restart them."""


def adapters():
    from . import agents
    out = []
    for m in sorted(pkgutil.iter_modules(agents.__path__), key=lambda m: m.name):
        mod = importlib.import_module(f"{agents.__name__}.{m.name}")
        out.extend(getattr(mod, "ADAPTERS", []))
    return out


def inspect_all(ctx, only=None, include_absent=False):
    res = []
    for a in adapters():
        if only and a.key not in only:
            continue
        try:
            present = a.detect(ctx)
        except Exception as e:  # an adapter bug must not stop setup for the other agents
            res.append((a, Result(a.name, MANUAL, detail=f"detection failed: {type(e).__name__}: {e}")))
            continue
        if not present:
            if include_absent:
                res.append((a, Result(a.name, ABSENT)))
            continue
        try:
            r = a.inspect(ctx)
        except core.ConfigError as e:
            r = Result(a.name, MANUAL, detail=str(e), manual=getattr(a, "manual_hint", lambda c: "")(ctx))
        except Exception as e:
            r = Result(a.name, MANUAL, detail=f"could not read its settings: {type(e).__name__}: {e}",
                       manual=getattr(a, "manual_hint", lambda c: "")(ctx))
        res.append((a, r))
    return res


COLOR = {GUARDED: "32", CHANGE: "33", MANUAL: "33", CANNOT: "31", LOCAL: "36", ABSENT: "90"}


def _fmt_state(state, tty):
    s = f"{state:13}"
    return f"\033[{COLOR.get(state, '0')}m{s}\033[0m" if tty else s


def print_table(results, out=sys.stdout, plan=False):
    tty = out.isatty()
    for a, r in results:
        label = "will guard" if (plan and r.state == CHANGE) else r.state
        print(f"  {a.name:28} {_fmt_state(label, tty)} {core.redact_urls(r.detail)}", file=out)
        if plan and r.state == CHANGE:
            for e in r.edits:
                print(f"  {'':28} {'':13}   {core.tilde(e.path)}: {core.redact_urls(e.summary)}", file=out)
        if r.state == MANUAL and r.manual:
            for line in r.manual.splitlines():
                print(f"  {'':28} {'':13}   {core.redact_urls(line)}", file=out)


def cmd_status(a):
    ctx = Ctx.make(port=a.port)
    results = inspect_all(ctx, include_absent=a.all)
    up = core.guard_listening(ctx.port)
    if a.json:
        print(json.dumps({"guard_port": ctx.port, "guard_running": up,
                          "agents": [{"agent": ad.key, "name": ad.name, "state": r.state, "detail": core.redact_urls(r.detail),
                                      "tested": ad.tested} for ad, r in results]}, indent=1))
        sys.exit(0 if up or not any(r.state == GUARDED for _, r in results) else 3)
    print(f"guard on 127.0.0.1:{ctx.port}: {'running' if up else 'NOT running (guarded agents cannot reach their provider)'}")
    if not results:
        print("no supported coding agent found for this user")
    print_table(results)
    print()
    print(LIMITS)
    sys.exit(0 if up or not any(r.state == GUARDED for _, r in results) else 3)


def cmd_setup(a):
    if a.undo:
        if not core.load_manifest()["runs"]:
            print("nothing to undo: setup has not changed any file")
            return
        print("undo: restoring the files setup changed")
        restored, conflicts = core.undo(force=a.force, service_undo=core.service_undo)
        if any(r.get("path", "").endswith(core.UNIT_NAME) for r in restored):
            import subprocess
            subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
        print(f"done: {len(restored)} file(s) restored or removed" + (f", {len(conflicts)} kept (see above)" if conflicts else ""))
        print("restart running agents so they pick up the restored settings")
        sys.exit(1 if conflicts else 0)

    only = set(a.only.split(",")) if a.only else None
    ctx = Ctx.make(port=a.port)
    results = inspect_all(ctx, only=only)
    print(f"llm-secret-guard setup{' (dry run: nothing is written)' if a.dry_run else ''}")
    print(f"guard address: http://127.0.0.1:{ctx.port}\n")
    if not results:
        print("no supported coding agent found for this user. `llm-secret-guard status --all` lists what is supported.")
    print_table(results, plan=True)

    edits = [e for _, r in results if r.state == CHANGE for e in r.edits]
    n_agent_edits = len(edits)
    paths = [os.path.realpath(e.path) for e in edits]
    if len(paths) != len(set(paths)):
        sys.exit("internal error: two agents want to change the same file; nothing was written")
    gc = core.guard_config_edit(ctx, mode=a.mode)
    actions, svc_note = [], None
    if gc:
        edits.append(gc)
    if not a.no_service:
        svc, why = core.service_plan(ctx)
        if svc:
            kind, path, content, summary = svc
            if core.read(path) != content:
                edits.append(core.FileEdit(path, content, summary, mode=0o644))
            actions.append({"kind": kind, "path": path})
        else:
            svc_note = why
    model_ok = os.path.exists(os.path.join(proxy.CONF_DIR, "model", "model.onnx"))

    print()
    if edits:
        print(f"{len(edits)} file(s) will change; each is backed up first and `secret-guard setup --undo` restores them.")
        for e in edits[n_agent_edits:]:
            print(f"  {core.tilde(e.path)}{'' if os.path.exists(e.path) else ' (new)'}: {core.redact_urls(e.summary)}")
    if not model_ok:
        print("the detection model is not installed yet: setup downloads it (about 300 MB, SHA-256 verified)")
    if svc_note:
        print(f"note: {svc_note}")
    print()
    print(LIMITS)
    print()
    if not edits and model_ok:
        print("nothing to change.")
        return
    if a.dry_run:
        print("dry run: nothing was written.")
        return
    if not a.yes:
        if not sys.stdin.isatty():
            sys.exit("not a terminal: run with --yes to apply, or --dry-run to only show the plan")
        if input("apply these changes? [y/N] ").strip().lower() not in ("y", "yes"):
            print("nothing was written.")
            return

    if not model_ok:
        from .. import cli
        from ..model import FetchError, fetch_model, load_manifest
        try:
            fetch_model(cli.default_model(), load_manifest(None), log=lambda m: print("  " + m))
        except (FetchError, OSError, ValueError) as e:
            sys.exit(f"model download failed ({e}); nothing was written. Fix the network and run setup again, "
                     f"or copy the files and use `llm-secret-guard fetch-model --from DIR` first.")
    # the files may have changed while the question was open: plan again and compare
    again = inspect_all(Ctx.make(port=a.port), only=only)
    planned = sorted((os.path.realpath(e.path), e.new) for _, r in results if r.state == CHANGE for e in r.edits)
    if sorted((os.path.realpath(e.path), e.new) for _, r in again if r.state == CHANGE for e in r.edits) != planned:
        sys.exit("an agent's config changed while setup was waiting; nothing was written. Run setup again.")
    proxy.private_conf_dir()
    try:
        rid = core.apply(edits, actions=actions, note="setup")
    except core.ConfigError as e:
        sys.exit(f"setup stopped: {e}")
    print(f"written ({len(edits)} file(s); backups in {core.tilde(os.path.join(core.setup_dir(), 'backups', rid))})")
    started = False
    for act in actions:
        started = core.service_start(act["kind"], act["path"]) or started
    if started:
        for _ in range(60):
            if core.guard_listening(ctx.port):
                break
            time.sleep(0.5)
    up = core.guard_listening(ctx.port)
    print(f"guard on 127.0.0.1:{ctx.port}: {'running' if up else 'not running yet'}")
    if not up:
        print("  start it now with: llm-secret-guard run &   (guarded agents cannot reach their provider while it is down)")
    mode = a.mode or core.load_guard_config().get("mode") or "observe"
    print(f"mode: {mode}." + (" Findings are only logged; see them with `llm-secret-guard log`. When they look right, "
                              "switch with `llm-secret-guard setup --mode block --yes`." if mode == "observe" else ""))
    print("restart agents that are already running. Check any time with `llm-secret-guard status`.")


def add_parsers(sub):
    s = sub.add_parser("setup", help="point installed coding agents at the guard (shows the plan first; --undo restores)")
    s.add_argument("--dry-run", action="store_true", help="only show what would change")
    s.add_argument("--yes", "-y", action="store_true", help="apply without asking")
    s.add_argument("--undo", action="store_true", help="restore every file setup changed")
    s.add_argument("--force", action="store_true", help="with --undo: also restore files you changed after setup")
    s.add_argument("--only", help="comma-separated agent keys (see `status --all --json`)")
    s.add_argument("--mode", choices=["observe", "block", "redact", "ask"], help="mode the guard runs in (default observe)")
    s.add_argument("--port", type=int, help="guard port (default 8787)")
    s.add_argument("--no-service", action="store_true", help="do not set up a login service for the guard")
    st = sub.add_parser("status", help="which agents are guarded, not guarded, or cannot be guarded")
    st.add_argument("--all", action="store_true", help="also list supported agents that are not installed")
    st.add_argument("--json", action="store_true")
    st.add_argument("--port", type=int)
    return {"setup": cmd_setup, "status": cmd_status}
