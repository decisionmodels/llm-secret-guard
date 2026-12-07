"""Core of `llm-secret-guard setup` and `status`: guard config, URL mapping, backups, apply and undo.

Adapters (one module per agent in this package) only *compute* new file contents from old ones; every write,
backup and undo goes through this module, so the safety rules live in one place:

- nothing is written without a plan that was shown first (`--dry-run` shows it and stops);
- each changed file is backed up byte-exact (mode 0600) before it is replaced, atomically, keeping its mode;
- a symlinked config file is edited at its target, so dotfile managers keep working;
- `--undo` restores a file only if it still has the bytes setup wrote; a file the user changed since is left
  alone and reported (use `--undo --force` to restore anyway);
- files with comments (JSONC, YAML or TOML that we cannot round-trip exactly) are not rewritten; the agent is
  reported as "manual" with the exact setting to add.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .. import proxy

GUARD_HOSTS = ("127.0.0.1", "localhost", "[::1]")
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1", "0.0.0.0", "host.docker.internal")
BLOCK_BEGIN = ">>> llm-secret-guard >>>"
BLOCK_END = "<<< llm-secret-guard <<<"

# state words, shared by setup and status
GUARDED = "guarded"          # requests already go through the guard
CHANGE = "not guarded"       # setup can change this (edits attached)
MANUAL = "manual"            # setup cannot edit safely; Result.manual says what to set
CANNOT = "cannot guard"      # the vendor's servers make the request
LOCAL = "local model"        # the agent talks to a model on this machine; nothing leaves it
ABSENT = "not installed"


class ConfigError(Exception):
    """A config file we cannot parse or must not rewrite; the adapter reports the agent as manual."""


@dataclass
class FileEdit:
    path: str                    # absolute path as the agent reads it (may be a symlink)
    new: bytes                   # full new content
    summary: str                 # one line for the plan, e.g. 'env.ANTHROPIC_BASE_URL = http://...'
    mode: int = 0o600            # mode for a new file; an existing file keeps its mode


@dataclass
class Result:
    agent: str
    state: str
    edits: list = field(default_factory=list)
    detail: str = ""             # one line shown in status / plan
    manual: str = ""             # exact instruction when state is MANUAL


@dataclass
class Ctx:
    home: str
    port: int
    system: str                  # 'linux', 'darwin', 'windows'
    wsl: bool
    env: dict
    upstreams: dict              # custom upstreams already in the guard config (name -> base)
    new_upstreams: dict = field(default_factory=dict)

    @classmethod
    def make(cls, port=None, home=None, env=None):
        env = dict(os.environ if env is None else env)
        home = home or os.path.expanduser("~")
        cfg = load_guard_config()
        system = platform.system().lower()
        wsl = system == "linux" and "microsoft" in platform.release().lower()
        cp = cfg.get("port")
        cp = cp if isinstance(cp, int) and not isinstance(cp, bool) and 1 <= cp <= 65535 else None
        return cls(home=home, port=int(port or cp or 8787), system=system, wsl=wsl, env=env,
                   upstreams=dict(cfg.get("upstreams") or {}))

    # paths -----------------------------------------------------------------------------------------------
    def p(self, *parts):
        return os.path.join(self.home, *parts)

    def xdg_config(self, *parts):
        base = self.env.get("XDG_CONFIG_HOME") or self.p(".config")
        return os.path.join(base, *parts)

    def appdata(self, *parts):
        """%APPDATA% on Windows, ~/Library/Application Support on macOS, XDG config on Linux."""
        if self.system == "windows":
            return os.path.join(self.env.get("APPDATA") or self.p("AppData", "Roaming"), *parts)
        if self.system == "darwin":
            return self.p("Library", "Application Support", *parts)
        return self.xdg_config(*parts)

    def which(self, name):
        return shutil.which(name, path=self.env.get("PATH"))

    # URLs ------------------------------------------------------------------------------------------------
    def base(self, route=""):
        return f"http://127.0.0.1:{self.port}/{route}".rstrip("/")

    def is_guard_url(self, url):
        try:
            u = urlsplit(url or "")
        except ValueError:
            return False
        return u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1") and u.port == self.port

    def is_old_guard_url(self, url):
        """A guard address on another port (e.g. after `setup --port N`): loopback host and a guard route."""
        try:
            u = urlsplit(url or "")
        except ValueError:
            return False
        first = (u.path or "/").lstrip("/").split("/", 1)[0]
        return (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1") and not self.is_guard_url(url)
                and (first in proxy.DEFAULT_UPSTREAMS or first == "u"))

    def is_local_url(self, url):
        try:
            u = urlsplit(url or "")
        except ValueError:
            return False
        return (u.hostname or "") in LOCAL_HOSTS and not self.is_guard_url(url) and not self.is_old_guard_url(url)

    def to_guard(self, url):
        """Rewrite a provider base URL so that it goes through the guard. Keeps the path after the provider base.

        Built-in upstreams map to their route (/openai, /anthropic, ...). Any other https URL is registered as a
        custom upstream named after its host (written to the guard config when setup applies) and mapped to
        /u/<name>/<path>. Returns None for URLs we must not touch (non-https remote URLs).
        """
        url = (url or "").strip()
        if not url or self.is_guard_url(url):
            return url or None
        try:
            u = urlsplit(url)
        except ValueError:
            return None
        if u.username or u.password or u.query or u.fragment:
            return None  # credentials or parameters in the URL: never copied into our config or printed; manual
        if self.is_old_guard_url(url):
            return self.base() + (u.path.rstrip("/") or "")
        for route, b in sorted(proxy.DEFAULT_UPSTREAMS.items(), key=lambda kv: -len(kv[1])):
            if url == b or url.startswith(b + "/"):
                return self.base(route) + url[len(b):]
        if u.scheme != "https" or not u.hostname:
            return None
        origin = f"https://{u.netloc}"
        name = None
        for k, v in {**self.upstreams, **self.new_upstreams}.items():
            if v.rstrip("/") == origin:
                name = k
        if not name:
            name = re.sub(r"[^a-z0-9]+", "-", u.hostname.lower()).strip("-")[:40] or "custom"
            taken = set(proxy.DEFAULT_UPSTREAMS) | {"u", "_guard"} | set(self.upstreams) | set(self.new_upstreams)
            n, i = name, 2
            while n in taken:
                n, i = f"{name}-{i}", i + 1
            name = n
            self.new_upstreams[name] = origin
        return self.base("u/" + name) + (u.path.rstrip("/") if u.path not in ("", "/") else "")


# guard config ----------------------------------------------------------------------------------------------
def guard_config_path():
    return os.path.join(proxy.CONF_DIR, "config.json")


def load_guard_config():
    try:
        with open(guard_config_path(), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def guard_config_edit(ctx, mode=None):
    """FileEdit for config.json: port, mode and the custom upstreams setup registered. None if unchanged."""
    cur = load_guard_config()
    new = dict(cur)
    new["port"] = ctx.port
    if mode:
        new["mode"] = mode
    ups = dict(cur.get("upstreams") or {})
    ups.update(ctx.new_upstreams)
    if ups:
        new["upstreams"] = ups
    if new == cur and os.path.exists(guard_config_path()):
        return None
    what = [f"port {ctx.port}"] + ([f"mode {mode}"] if mode else []) + [f"upstream {k} = {v}" for k, v in ctx.new_upstreams.items()]
    return FileEdit(guard_config_path(), (json.dumps(new, indent=2) + "\n").encode(), "guard config: " + ", ".join(what))


def run_args_from_config(argv):
    """Defaults for `run` from config.json; flags on the command line win. A bad value is skipped with a warning."""
    cfg = load_guard_config()
    extra = []
    has = lambda flag: any(x == flag or x.startswith(flag + "=") for x in argv)
    port = cfg.get("port")
    if port is not None and not has("--port"):
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
            extra += ["--port", str(port)]
        else:
            print(f"llm-secret-guard: ignoring port {port!r} in {guard_config_path()}", file=sys.stderr)
    if cfg.get("mode") in ("observe", "block", "redact", "ask") and not has("--mode"):
        extra += ["--mode", cfg["mode"]]
    given = {x.split("=", 1)[0] for i, x in enumerate(argv) if i and argv[i - 1] == "--upstream"}
    ups = cfg.get("upstreams")
    for k, v in (ups.items() if isinstance(ups, dict) else []):
        ok = (isinstance(k, str) and isinstance(v, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", k)
              and k not in proxy.DEFAULT_UPSTREAMS and k != "u" and re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?", v))
        if not ok:
            print(f"llm-secret-guard: ignoring upstream {k!r} in {guard_config_path()}", file=sys.stderr)
        elif k not in given:
            extra += ["--upstream", f"{k}={v}"]
    return argv + extra


# text helpers for adapters --------------------------------------------------------------------------------
def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def load_json(path, allow_missing=True):
    """Plain JSON object from a file, {} if missing. Raises ConfigError for comments/JSON5 (cannot round-trip)."""
    raw = read(path)
    if raw is None:
        if allow_missing:
            return {}
        raise ConfigError(f"{path} not found")
    text = raw.decode("utf-8-sig", errors="strict") if raw else ""
    if not text.strip():
        return {}
    try:
        d = json.loads(text)
    except ValueError:
        raise ConfigError(f"{tilde(path)} is not plain JSON (comments or trailing commas), so it is not rewritten")
    if not isinstance(d, dict):
        raise ConfigError(f"{tilde(path)} does not hold a JSON object")
    return d


def dump_json(d, indent=2):
    return (json.dumps(d, indent=indent, ensure_ascii=False) + "\n").encode()


def managed_block(text, lines, comment="#"):
    """Insert or replace the llm-secret-guard block (marker comments) in a text file; returns the new text."""
    begin, end = f"{comment} {BLOCK_BEGIN}", f"{comment} {BLOCK_END}"
    block = "\n".join([begin, *lines, end])
    pat = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.S)
    if pat.search(text):
        return pat.sub(lambda m: block, text, count=1)
    sep = "" if not text or text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    return text + sep + block + "\n"


def has_block(text, comment="#"):
    return f"{comment} {BLOCK_BEGIN}" in (text or "")


_CRED = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]*@")
_QUERY = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s?#]*)[?#][^\s]*")


def redact_urls(text):
    """Strip userinfo, query strings and fragments from any URL in a line we print (they can hold tokens)."""
    return _QUERY.sub(lambda m: m.group(1) + "?…", _CRED.sub(lambda m: m.group(1) + "…@", text or ""))


def tilde(path):
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path == home or path.startswith(home + os.sep) else path


# apply / undo ---------------------------------------------------------------------------------------------
def setup_dir():
    return os.path.join(proxy.CONF_DIR, "setup")


def manifest_path():
    return os.path.join(setup_dir(), "manifest.json")


def load_manifest():
    try:
        with open(manifest_path(), encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict) and isinstance(d.get("runs"), list):
            return d
    except (OSError, ValueError):
        pass
    return {"schema": 1, "runs": []}


def _private_dir(p):
    os.makedirs(p, mode=0o700, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass


def _atomic_write(path, data, mode):
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".lsg-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _save_manifest(m):
    _private_dir(setup_dir())
    _atomic_write(manifest_path(), (json.dumps(m, indent=1) + "\n").encode(), 0o600)


def sha(b):
    return hashlib.sha256(b).hexdigest() if b is not None else None


_MISSING = {"__llm_secret_guard_missing__": True}


def _json_obj(b):
    try:
        d = json.loads(b.decode("utf-8-sig"))
        return d if isinstance(d, dict) else None
    except (ValueError, UnicodeDecodeError, AttributeError):
        return None


def json_changes(old, new, path=()):
    """Leaf changes from old to new JSON objects: [[keypath, old value or _MISSING, new value]]. Removals too."""
    out = []
    for k in new:
        o = old.get(k, _MISSING) if isinstance(old, dict) else _MISSING
        if isinstance(new[k], dict) and isinstance(o, dict) and o is not _MISSING:
            out += json_changes(o, new[k], path + (k,))
        elif o != new[k]:
            out.append([list(path + (k,)), o, new[k]])
    if isinstance(old, dict):
        for k in old:
            if k not in new:
                out.append([list(path + (k,)), old[k], _MISSING])
    return out


def _get(d, keypath):
    for k in keypath:
        if not isinstance(d, dict) or k not in d:
            return _MISSING
        d = d[k]
    return d


def _set(d, keypath, value):
    for k in keypath[:-1]:
        d = d.setdefault(k, {})
    if value == _MISSING:
        d.pop(keypath[-1], None)
    else:
        d[keypath[-1]] = value


def _indent_of(text):
    m = re.search(r"\n([ \t]+)\S", text)
    return m.group(1) if m else 2


def json_revert(cur_bytes, changes):
    """Revert only setup's own changes in a JSON file the agent rewrote after setup. None if not possible
    (not JSON any more, or the user/agent changed one of setup's own values)."""
    cur = _json_obj(cur_bytes)
    if cur is None:
        return None
    for keypath, _old, new in changes:
        if _get(cur, keypath) != new:
            return None
    for keypath, old, _new in changes:
        _set(cur, keypath, old)
    # a container setup created is recorded as one change with old = _MISSING, so it is removed whole
    text = cur_bytes.decode("utf-8-sig")
    return (json.dumps(cur, indent=_indent_of(text), ensure_ascii=False) + ("\n" if text.endswith("\n") else "")).encode()


def apply(edits, actions=(), note=""):
    """Write edits with byte-exact backups; record them in the manifest. Returns the run id.

    actions: list of {"kind": "service", ...} records describing side effects that undo must reverse.
    """
    m = load_manifest()
    rid = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    bdir = os.path.join(setup_dir(), "backups", rid)
    _private_dir(setup_dir())
    _private_dir(os.path.join(setup_dir(), "backups"))
    _private_dir(bdir)
    run = {"id": rid, "time": rid, "note": note, "edits": [], "actions": list(actions)}
    # record the run before touching files, so a crash halfway still leaves undo information
    m["runs"].append(run)
    for i, e in enumerate(edits):
        target = os.path.realpath(e.path)
        old = read(target)
        rec = {"path": e.path, "target": target, "existed": old is not None, "summary": e.summary}
        if old is not None:
            b = os.path.join(bdir, f"{i:02d}-{os.path.basename(target)}")
            _atomic_write(b, old, 0o600)
            rec["backup"] = b
            rec["sha_before"] = sha(old)
            rec["mode"] = stat.S_IMODE(os.stat(target).st_mode)
        rec["sha_after"] = sha(e.new)
        o, n = _json_obj(old if old is not None else b"{}"), _json_obj(e.new)
        if o is not None and n is not None:
            rec["json_changes"] = json_changes(o, n)
        run["edits"].append(rec)
        _save_manifest(m)
        try:
            _atomic_write(target, e.new, rec.get("mode", e.mode))
        except OSError as err:
            run["edits"].pop()
            for done in reversed(run["edits"]):  # put back what this run already wrote
                if done["existed"]:
                    with open(done["backup"], "rb") as f:
                        _atomic_write(done["target"], f.read(), done.get("mode", 0o600))
                else:
                    try:
                        os.unlink(done["target"])
                    except FileNotFoundError:
                        pass
            m["runs"].remove(run)
            _save_manifest(m)
            raise ConfigError(f"could not write {tilde(target)} ({err.strerror}); every file of this run was put back")
    _save_manifest(m)
    return rid


def undo(force=False, log=print, service_undo=None):
    """Restore every file setup changed, newest run first. Returns (restored, conflicts)."""
    m = load_manifest()
    restored, conflicts = [], []
    for run in reversed(list(m["runs"])):
        if service_undo:
            for a in reversed(run.get("actions", [])):
                service_undo(a, log)
        left = []
        for rec in reversed(run["edits"]):
            target = rec["target"]
            cur = read(target)
            if cur is not None and sha(cur) != rec["sha_after"] and sha(cur) != rec.get("sha_before") and not force:
                reverted = json_revert(cur, rec["json_changes"]) if rec.get("json_changes") else None
                if reverted is not None:
                    _atomic_write(target, reverted, stat.S_IMODE(os.stat(target).st_mode))
                    log(f"  reverted {tilde(target)}: the file changed after setup, so only setup's own settings "
                        f"were taken out (original: {tilde(rec.get('backup', '(none)'))})")
                    restored.append(rec)
                    continue
                conflicts.append(rec)
                left.append(rec)
                log(f"  kept     {tilde(target)}: changed after setup; your version stays. "
                    f"The original is in {tilde(rec.get('backup', '(none, file was new)'))}. Use --undo --force to restore it.")
                continue
            if rec["existed"]:
                try:
                    with open(rec["backup"], "rb") as f:
                        data = f.read()
                except OSError:
                    conflicts.append(rec)
                    left.append(rec)
                    log(f"  kept     {tilde(target)}: its backup {tilde(rec['backup'])} is missing")
                    continue
                _atomic_write(target, data, rec.get("mode", 0o600))
                log(f"  restored {tilde(target)}")
            elif cur is not None:
                os.unlink(target)
                log(f"  removed  {tilde(target)} (setup had created it)")
            restored.append(rec)
        run["edits"] = list(reversed(left))
        run["actions"] = []
        if not left:
            m["runs"].remove(run)
        _save_manifest(m)
    return restored, conflicts


# service ---------------------------------------------------------------------------------------------------
from xml.sax.saxutils import escape as xml_escape  # noqa: E402

UNIT_NAME = "llm-secret-guard.service"


def _systemd_escape(path):
    return path.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
PLIST_LABEL = "io.decisionmodels.llm-secret-guard"


def guard_exe():
    exe = shutil.which("llm-secret-guard")
    return os.path.realpath(exe) if exe and os.path.isabs(exe) else None


def service_plan(ctx):
    """(kind, path, content, summary) for a login service that runs the guard, or None with a reason."""
    exe = guard_exe()
    if not exe:
        return None, "the llm-secret-guard command is not on PATH, so no service was set up"
    if ctx.system == "linux":
        if not shutil.which("systemctl") or subprocess.run(["systemctl", "--user", "show-environment"],
                                                         capture_output=True).returncode != 0:
            return None, "no systemd user session here (common on WSL); start the guard yourself: llm-secret-guard run &"
        path = ctx.xdg_config("systemd", "user", UNIT_NAME)
        unit = (f"[Unit]\nDescription=llm-secret-guard (local secret check for coding agents)\nAfter=network-online.target\n\n"
                f"[Service]\nExecStart=\"{_systemd_escape(exe)}\" run --quiet\nRestart=on-failure\nRestartSec=2\n\n"
                f"[Install]\nWantedBy=default.target\n")
        return ("systemd", path, unit.encode(), f"user service {UNIT_NAME} (starts at login)"), None
    if ctx.system == "darwin":
        path = ctx.p("Library", "LaunchAgents", PLIST_LABEL + ".plist")
        log = os.path.join(proxy.CONF_DIR, "service.log")
        plist = (f'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                 f'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n'
                 f"<key>Label</key><string>{PLIST_LABEL}</string>\n"
                 f"<key>ProgramArguments</key><array><string>{xml_escape(exe)}</string><string>run</string><string>--quiet</string></array>\n"
                 f"<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n"
                 f"<key>StandardErrorPath</key><string>{xml_escape(log)}</string>\n</dict></plist>\n")
        return ("launchd", path, plist.encode(), f"LaunchAgent {PLIST_LABEL} (starts at login)"), None
    return None, "automatic start is not supported on this system; start the guard yourself: llm-secret-guard run"


def service_start(kind, path, log=print):
    if kind == "systemd":
        for cmd in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", UNIT_NAME],
                    ["systemctl", "--user", "restart", UNIT_NAME]):
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                log(f"  warning: {' '.join(cmd)} failed: {r.stderr.strip()[:200]}")
                return False
        return True
    if kind == "launchd":
        uid = os.getuid()
        subprocess.run(["launchctl", "bootout", f"gui/{uid}/{PLIST_LABEL}"], capture_output=True)
        r = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", path], capture_output=True, text=True)
        if r.returncode != 0:
            log(f"  warning: launchctl bootstrap failed: {r.stderr.strip()[:200]}")
            return False
        return True
    return False


def service_undo(action, log=print):
    if action.get("kind") == "systemd":
        subprocess.run(["systemctl", "--user", "disable", "--now", UNIT_NAME], capture_output=True)
        log(f"  stopped  {UNIT_NAME}")
    elif action.get("kind") == "launchd":
        subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{PLIST_LABEL}"], capture_output=True)
        log(f"  stopped  {PLIST_LABEL}")


def guard_listening(port, timeout=0.5):
    import socket
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()
