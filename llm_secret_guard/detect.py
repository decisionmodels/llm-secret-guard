"""Pattern layer of the guard: candidate extraction + rule verdicts.

Every candidate is a span (start, end) in the text with the rules that fired. The rule verdict (`rule_secret`) is the
pattern-only decision; the model layer re-scores every candidate with its context. Recall of the whole guard is bounded
by candidate recall, so candidate extraction is deliberately broad and the rule verdict deliberately conventional
(close to what gitleaks / detect-secrets do).
"""
from __future__ import annotations

import hashlib
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_VERSION = "2026-12-27.1"  # bump on any rule change: scan caches are keyed by it
DEFAULT_MAX_CANDIDATES = 5000


class TooManyCandidatesError(ValueError):
    """Raised when a single string produces more candidates than max_candidates."""


def shannon(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def char_classes(s: str) -> int:
    return sum([any(ch.islower() for ch in s), any(ch.isupper() for ch in s), any(ch.isdigit() for ch in s),
                any(not ch.isalnum() for ch in s)])


@dataclass
class Cand:
    start: int
    end: int
    rules: set = field(default_factory=set)
    cls: str = ""            # best guess class from the strongest rule
    rule_secret: bool = False
    strength: int = 0        # 3 = known format, 2 = keyword/structure, 1 = entropy/prose only
    exact_format: bool = False  # True for unambiguous, non-placeholder vendor formats / PEM keys

    def merge(self, o: "Cand"):
        self.start, self.end = min(self.start, o.start), max(self.end, o.end)
        self.rules |= o.rules
        if o.strength > self.strength:
            self.cls, self.strength = o.cls, o.strength
        self.rule_secret = self.rule_secret or o.rule_secret
        self.exact_format = self.exact_format or o.exact_format


# ---- known formats (strength 3, rule verdict = secret) ----
LB = r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f][0-9A-Fa-f]))"
PREFIX_RULES = [
    ("aws_access_key_id", LB + r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"),
    ("gcp_api_key", LB + r"AIza[0-9A-Za-z_\-]{35}(?![A-Za-z0-9])"),
    ("openai_api_key", LB + r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,200}T3BlbkFJ[A-Za-z0-9_\-]{16,200}"),
    ("openai_api_key", LB + r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{32,200}"),
    ("anthropic_api_key", LB + r"sk-ant-(?:api03|admin01|oat01|ort01)-[A-Za-z0-9_\-]{80,120}"),
    ("hf_token", LB + r"hf_[A-Za-z]{34}\b"),
    ("openrouter_key", LB + r"sk-or-v1-[0-9a-f]{64}\b"),
    ("groq_key", LB + r"gsk_[A-Za-z0-9]{52}\b"),
    ("xai_key", LB + r"xai-[A-Za-z0-9]{80}\b"),
    ("github_token", LB + r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    ("github_token", LB + r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b"),
    ("gitlab_token", LB + r"glpat-[A-Za-z0-9_\-]{20}(?![A-Za-z0-9])"),
    ("stripe_secret_key", LB + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,99}\b"),
    ("stripe_webhook_secret", LB + r"whsec_[A-Za-z0-9]{32,}\b"),
    ("slack_bot_token", LB + r"xox[abposr]-(?:2-)?[0-9]{8,13}-[0-9]{8,13}-[A-Za-z0-9]{20,40}\b"),
    ("slack_webhook_url", r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,30}"),
    ("discord_bot_token", LB + r"[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,40}\b"),
    ("telegram_bot_token", LB + r"[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}(?![A-Za-z0-9])"),
    ("sendgrid_key", LB + r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9])"),
    ("npm_token", LB + r"npm_[A-Za-z0-9]{36}\b"),
    ("pypi_token", LB + r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}"),
    ("jwt_token", LB + r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}"),
    ("azure_connection_string", r"DefaultEndpointsProtocol=https?;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{40,}[^\s\"'\\]*"),
    ("slack_webhook_url", r"https://discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,70}"),
]
PREFIX_RE = [(c, re.compile(p)) for c, p in PREFIX_RULES]
NEEDLES = {"aws_access_key_id": ("AKIA", "ASIA", "ABIA", "ACCA"), "gcp_api_key": ("AIza",),
           "openai_api_key": ("T3BlbkFJ", "sk-proj-", "sk-svcacct-", "sk-admin-"),
           "anthropic_api_key": ("sk-ant-",), "hf_token": ("hf_",), "openrouter_key": ("sk-or-v1-",), "groq_key": ("gsk_",),
           "xai_key": ("xai-",), "github_token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), "gitlab_token": ("glpat-",),
           "stripe_secret_key": ("_live_", "_test_"), "stripe_webhook_secret": ("whsec_",), "slack_bot_token": ("xox",),
           "slack_webhook_url": ("hooks.slack.com", "/api/webhooks/"), "telegram_bot_token": (":AA",), "sendgrid_key": ("SG.",),
           "npm_token": ("npm_",), "pypi_token": ("pypi-",), "jwt_token": ("eyJ",), "azure_connection_string": ("AccountKey=",)}

# Exact, unambiguous secret formats that cannot be overruled by the model when non-placeholder.
# Deliberately excludes jwt_token (common in docs/ID tokens/tests), seed_phrase (BIP39 prose), and
# discord_bot_token (no vendor prefix) as well as all generic/entropy/keyword rules.
EXACT_FORMAT_CLASSES = frozenset({
    "aws_access_key_id",
    "gcp_api_key",
    "openai_api_key",
    "anthropic_api_key",
    "hf_token",
    "openrouter_key",
    "groq_key",
    "xai_key",
    "github_token",
    "gitlab_token",
    "stripe_secret_key",
    "stripe_webhook_secret",
    "slack_bot_token",
    "slack_webhook_url",
    "telegram_bot_token",
    "sendgrid_key",
    "npm_token",
    "pypi_token",
    "azure_connection_string",
    "private_key_pem",
    "ssh_private_key",
})
# SHA-256 hashes of official verbatim public documentation sample keys (AWS / Stripe / GitHub / Azurite) so no key-shaped literal sits here.
DOC_EXAMPLE_SHA256 = frozenset({
    "1a5d44a2dca19669d72edf4c4f1c27c4c1ca4b4408fbb17f6ce4ad452d78ddb3",  # AWS docs AKIA sample
    "cb20d34a7adda2f5d2043836051e242fd4c2b233e02c80c91fe9d5af9b100574",  # AWS docs ASIA sample
    "c6ea27c534f993d31f0aef882e3d200e7b87470c379ae79c8f9b19d3bd363dc9",  # AWS docs AKIA secondary sample
    "2cafc0970149a84f3b9e62eaf169f36f59907a3b3e31f7b82e68c69cd27f7326",  # Stripe docs sk_test sample 1
    "f2d6ca16515033e5dce14eba840b979d27b5cbae24bb3e5bf484339667f86397",  # Stripe docs sk_test sample 2
    "bc3ae723f57c6b9e3fd80b699fcc420f6074b0b1718039669d22631d508ac0a7",  # GitHub OAuth docs gho_ sample
    "0011cc25eb4320717494d2703e8cba85743e71b500283c21c8b88147992f9059",  # Microsoft Azurite emulator AccountKey
})
EXACT_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:example|placeholder|changeme|dummy|redacted|your[_-]?key|your[_-]?token|"
    r"insert[_-]?here|not[_-]?a[_-]?key|fake[_-]?key|test[_-]?key|test[_-]?token|"
    r"sample[_-]?key|unit[_-]?test|mock[_-]?key|for[_-]?testing)"
)
EXACT_PLACEHOLDER_PREFIX_RE = re.compile(r"(?i)^(?:test|fake|dummy|sample|mock|invalid|your)[_-]")
REPEAT_RUN_RE = re.compile(r"(.)\1{7,}")
PEM_REPEAT_RUN_RE = re.compile(r"(.)\1{15,}")
SEQUENTIAL_RUNS = ("01234567", "12345678", "23456789", "abcdefgh", "qwertyui")
PEM_BODY_RE = re.compile(r"-----BEGIN [^-]+-----([\s\S]*)-----END [^-]+-----")
PEM_ESCAPED_WS_RE = re.compile(r"(?<!\\)\\+[nrt]")
PEM_HEADER_LINE_RE = re.compile(r"(?m)^[ \t+]*(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):[ \t]*.*$")
PEM_B64_RE = re.compile(r"^[A-Za-z0-9+/=_\-]+$")
AZURE_ACCOUNT_KEY_RE = re.compile(r"AccountKey=([^;\s\"'\\]+)")
SLUG_BODY_RE = re.compile(r"^(?:[a-z]{2,}|[A-Z][a-z]{2,})(?:[-_](?:[a-z]{2,}|[A-Z][a-z]{2,}|[0-9]{1,4})){3,}$")
WORDY_CHECK_CLASSES = frozenset({"openai_api_key", "anthropic_api_key", "gitlab_token", "gcp_api_key"})

PEM_RE = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----[\s\S]{16,9000}?-----END \1-----")
URL_CRED_RE = re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://([^\s:/@\"'<>]{0,64}):([^\s@\"'<>]{1,128})@[^\s\"'<>]+")

KEYWORDS = (r"(?:api[_\-.]?key|apikey|access[_\-.]?key|secret|token|passw(?:or)?d|passwd|pwd|pass|auth|credential|"
            r"private[_\-.]?key|client[_\-.]?secret|signing[_\-.]?key|encryption[_\-.]?key|webhook|bearer|session|"
            r"cookie|dsn|conn(?:ection)?[_\-.]?string|database[_\-.]?url|db[_\-.]?url|kennwort|passwort|mnemonic|seed)")
KW_RE = re.compile(KEYWORDS)
ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
ASSIGN_TAIL_RE = re.compile(
    r"[A-Za-z0-9_\-.\]\"']{0,30}\s*"
    r"(?:=>|:=|=|:|\s+(?=[\"']))\s*"
    r"(?:\"((?:[^\"\\\n]|\\.){1,400})\"|'([^'\n]{1,400})'|`([^`\n]{1,400})`|([^\s,;\"'`)}\]>]{1,400}))")
KEYCHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.[]\"'")
ASSIGN_RE = re.compile(
    r"(?i)([A-Za-z0-9_\-.\[\]\"']{0,40}" + KEYWORDS + r"[A-Za-z0-9_\-.\]\"']{0,30})\s*"
    r"(?:=>|:=|=|:|\s+(?=[\"']))\s*"
    r"(?:\"((?:[^\"\\\n]|\\.){1,400})\"|'([^'\n]{1,400})'|`([^`\n]{1,400})`|([^\s,;\"'`)}\]>]{1,400}))")
HEADER_RE = re.compile(r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|cookie|set-cookie|x-goog-api-key)\b\s*[:=]\s*[\"']?(?:(bearer|basic|token|bot)\s+)?([^\s\"',;]{8,2000})")
CLI_GLUED_RE = re.compile(r"(?:^|\s)-p([^\s\"']{4,200})")
CLI_RE = re.compile(r"(?:^|\s)(-p|--password|--passwd|--pass|--token|--api-key|--apikey|--secret|--auth-token|-u|--user|--client-secret|--access-key|--secret-key)[ =](?:\"([^\"\n]{3,200})\"|'([^'\n]{3,200})'|([^\s\"']{3,200}))")
PROSE_RE = re.compile(
    r"(?i)\b(passwor[dt]s?|kennwort|pw|pwd|passphrase|passcode|pin|mot de passe|contrase(?:ñ|n)a|has(?:ł|l)o|senha|"
    r"login|zugangsdaten|credentials?|creds)\b[^\n]{0,40}?"
    r"(?:\bis\b|\bist\b|\blautet\b|\best\b|\bes\b|\bto\b|\bwynosi\b|\bé\b|:|=|\bwas\b|\bwar\b|\bfür\b|\bnow\b|\bjetzt\b)\s*"
    r"[\"'`“„«]?([^\s\"'`”“«»]{4,64})")
PROSE_JA_RE = re.compile(r"(パスワード|暗証番号)[^\n]{0,10}?(?:は|：|:)\s*[「\"']?([^\s」\"'。、]{4,64})")
TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-.~%$!@#*]{16,}")
HEXISH = re.compile(r"^[0-9a-fA-F]+$")
B64ISH = re.compile(r"^[A-Za-z0-9+/=_\-]+$")

STOP_VALUES = {"", "true", "false", "null", "none", "nil", "undefined", "required", "optional", "string", "str", "int",
               "password", "passwd", "secret", "token", "changeme", "change_me", "xxx", "todo", "tbd", "example",
               "your_password", "yourpassword", "placeholder", "redacted", "hidden", "dummy", "test", "***", "…", "...",
               "env", "default", "empty", "self", "this", "value", "masked"}
PLACEHOLDER_RE = re.compile(r"(?i)^(?:<[^>]*>|\{\{[^}]*\}\}|\$\{[^}]*\}|(?-i:\$[A-Z_][A-Z0-9_]*$)|(?-i:%[A-Z_]+%$)|\[[^\]]*\]|x{4,}|\*{3,}|•{3,}|"
                            r"\.{3,}|your[_\-]|insert|replace|changeme|example|dummy|placeholder|redacted|<?todo)")
ENVREF_RE = re.compile(r"(?:process\.env|os\.environ|os\.getenv|getenv|System\.getenv|ENV\[|secrets\.|\.Values\.|env\(|Environment\.)")
CODEISH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*(?:\(\)?)?$")

with open(os.path.join(HERE, "bip39_english.txt")) as f:
    BIP39 = set(w.strip() for w in f if w.strip())
WORD_RE = re.compile(r"[a-z]+")
NEAR_KW_RE = re.compile(r"(?:passw(?:or)?[dt]|passwd|pwd|\bpw\b|\bpass\b|passphrase|passcode|\bpin\b|kennwort|mot de passe|"
                        r"contrase(?:ñ|n)a|has(?:ł|l)o|senha|パスワード|暗証番号|\bpsk\b|requirepass|securestring|secret|token|"
                        r"api[_\-. ]?key|apikey|credential|zugangsdaten|\bcreds?\b|\blogin\b|private[_\-. ]?key|"
                        r"\bauth(?:[_\-. ]?(?:token|key|code|secret|header))?\b|authori[sz]ation\b|authentication\b|salt|pepper)")
PASSY_RE = re.compile(r"(?i)pass|\bpw|pwd|kennwort|psk|secret|salt|pepper|パスワード|暗証|has(?:ł|l)o|senha|contrase|mot de passe")
NEAR_TOK_RE = re.compile(r"\"([^\"\n]{4,100})\"|'([^'\n]{4,100})'|`([^`\n]{4,100})`|「([^」\n]{4,64})」|([^\s\"'`,;()\[\]{}<>「」]{4,100})")
COMMON_WORD_RE = re.compile(r"^[A-Za-zÄÖÜäöüß\-]+[.:!?]?$")


def looks_placeholder(v: str) -> bool:
    lv = v.lower().strip()
    return lv in STOP_VALUES or bool(PLACEHOLDER_RE.search(v)) or bool(ENVREF_RE.search(v))


def entropy_secretish(v: str) -> bool:
    """detect-secrets-like high-entropy check (hex > 3.0, base64 > 4.5 with length >= 20)."""
    if len(v) < 16:
        return False
    if HEXISH.match(v):
        return len(v) >= 20 and shannon(v) > 3.0
    if B64ISH.match(v):
        return len(v) >= 20 and shannon(v) > 4.5
    return False


def value_secretish(v: str) -> bool:
    """Rule verdict for a value found next to a secret keyword (gitleaks generic-api-key style)."""
    if looks_placeholder(v) or len(v) < 6:
        return False
    if CODEISH_RE.match(v) and char_classes(v) <= 2 and not any(ch.isdigit() for ch in v):
        return False  # identifiers like config.password, getToken()
    if len(v) >= 16:
        return shannon(v) >= 3.0
    return char_classes(v) >= 3 or (char_classes(v) >= 2 and shannon(v) >= 2.8)


# commands whose -p flag takes a password (elsewhere -p means parents, port, plugin, publish ...)
P_PASSWORD_CMDS = {"mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlcheck", "mysqlpump", "mariadb", "mariadb-dump",
                   "mariadb-admin", "sshpass", "7z", "7za", "7zr", "rar", "unrar", "mysqlsh"}
LOGIN_TOOLS = {"docker", "podman", "helm", "nerdctl", "buildah", "skopeo", "oras", "oc", "crane", "regctl"}
CMD_SPLIT_RE = re.compile(r"&&|\|\||[;|\n`(]|\$\(")


def p_is_password(text: str, flag_pos: int) -> bool:
    """True when the -p flag at flag_pos belongs to a command where -p means password (mysql -p..., sshpass -p ...)."""
    seg = text[max(0, flag_pos - 300):flag_pos]
    parts = CMD_SPLIT_RE.split(seg)
    words = parts[-1].split() if parts else []
    prev = ""
    for w in words:
        if "=" in w and not w.startswith("-"):
            continue  # VAR=value prefix
        w = w.rsplit("/", 1)[-1].strip("\"'$")
        if not w or w.isdigit():
            continue  # shell history numbers, prompts
        if w in ("sudo", "env", "exec", "time", "nice", "command") or (w.startswith("-") and not prev):
            continue  # wrappers: look at the next word
        if prev in LOGIN_TOOLS:
            return w == "login"  # docker/podman/helm ... login -u x -p <password>
        if w in LOGIN_TOOLS:
            prev = w
            continue
        return w in P_PASSWORD_CMDS
    return False


EMAIL_RE = re.compile(r"[A-Za-z0-9._+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,24}")
SEG_SPLIT_RE = re.compile(r"[/\\]+")
PART_SPLIT_RE = re.compile(r"[\-_.~:]+")
PART_OK_RE = re.compile(r"^(?:[a-z]{1,24}|(?:[A-Z][a-z]+){1,4}|[A-Z]{1,8}|[0-9]{1,14}|[A-Za-z0-9]{1,6}|[a-z]+[0-9]{1,4}[a-z]{0,3}|"
                        r"[A-Z][a-z]+[0-9]{1,4}[A-Za-z]{0,2})$")
WORD_PART_RE = re.compile(r"^(?:[a-z]{3,24}|(?:[A-Z][a-z]+){1,4}|[A-Z]{3,8})$")
RANDISH_PART_RE = re.compile(r"^[a-z0-9]{5,12}$")


def wordy_token(v: str) -> bool:
    """A token built from words, numbers and short codes only, joined by / - _ . (paths, URL paths, slugs, model ids).
    Random secrets (base62/base64/hex runs) fail this because they hold long mixed parts. Needs >= 2 parts. Lowercase
    random suffixes (slug ids, pod hashes, up to 12 chars) are allowed while word parts outnumber them."""
    if "+" in v or "=" in v or "%" in v or "@" in v:
        return False  # base64 / url-encoded / user@host credentials
    parts = [p for seg in SEG_SPLIT_RE.split(v) for p in PART_SPLIT_RE.split(seg) if p]
    if len(parts) < 2:
        return False
    words = rand = 0
    for p in parts:
        if PART_OK_RE.match(p):
            words += bool(WORD_PART_RE.match(p))
        elif RANDISH_PART_RE.match(p):
            rand += 1
        else:
            return False
    return rand == 0 or words > rand


def _exact_payload(cls: str, val: str) -> str:
    """Return the variable/secret payload portion of an exact-format match (stripping fixed vendor prefixes/headers)."""
    if cls == "aws_access_key_id":
        return val[4:]
    if cls == "gcp_api_key":
        return val[4:]
    if cls == "openai_api_key":
        body = re.sub(r"^sk-(?:proj-|svcacct-|admin-)?", "", val)
        return body.replace("T3BlbkFJ", "")
    if cls == "anthropic_api_key":
        return re.sub(r"^sk-ant-(?:api03|admin01|oat01|ort01)-", "", val)
    if cls == "hf_token":
        return val[3:]
    if cls == "openrouter_key":
        return val[9:]
    if cls in ("groq_key", "xai_key", "npm_token"):
        return val[4:]
    if cls == "github_token":
        return re.sub(r"^(?:ghp|gho|ghu|ghs|ghr|github_pat)_", "", val).replace("_", "")
    if cls == "gitlab_token":
        return val[6:]
    if cls == "stripe_secret_key":
        return re.sub(r"^(?:sk|rk)_(?:live|test)_", "", val)
    if cls == "stripe_webhook_secret":
        return val[6:]
    if cls == "slack_bot_token":
        return val.rsplit("-", 1)[-1]
    if cls == "slack_webhook_url":
        return val.rsplit("/", 1)[-1]
    if cls == "telegram_bot_token":
        return val.split(":AA", 1)[-1]
    if cls == "sendgrid_key":
        return val[3:].replace(".", "")
    if cls == "pypi_token":
        return val[len("pypi-AgEIcHlwaS5vcmc"):] if val.startswith("pypi-AgEIcHlwaS5vcmc") else val[5:]
    if cls == "azure_connection_string":
        m = AZURE_ACCOUNT_KEY_RE.search(val)
        return m.group(1) if m else ""
    if cls in ("private_key_pem", "ssh_private_key"):
        m = PEM_BODY_RE.search(val)
        if not m:
            return ""
        b = PEM_ESCAPED_WS_RE.sub("\n", m.group(1))  # JSON-escaped line breaks
        b = PEM_HEADER_LINE_RE.sub("", b)  # PKCS#1 / PGP armor headers
        return "".join(b.split())
    return val


def is_exact_format_secret(cls: str, val: str) -> bool:
    """True when `val` matches an unambiguous vendor secret format (or PEM private key) and is NOT an obvious
    placeholder, documentation sample, repeated-char dummy, or all-caps English word."""
    if cls not in EXACT_FORMAT_CLASSES:
        return False
    if hashlib.sha256(val.encode()).hexdigest() in DOC_EXAMPLE_SHA256:
        return False
    body = _exact_payload(cls, val)
    if len(body) < 12:
        return False
    if hashlib.sha256(body.encode()).hexdigest() in DOC_EXAMPLE_SHA256:
        return False
    pem = cls in ("private_key_pem", "ssh_private_key")  # OpenSSH header itself holds a run of nine "A"
    if pem and not PEM_B64_RE.fullmatch(body):
        return False
    if cls == "aws_access_key_id" and val.startswith("ASIA") and not any(ch.isdigit() for ch in body):
        return False  # all-caps words like ASIAPACIFICREGIONONE stay model-scored
    if cls == "slack_bot_token" and "-00000000" in val:
        return False
    if shannon(body) < 2.4 or (PEM_REPEAT_RUN_RE if pem else REPEAT_RUN_RE).search(body):
        return False
    low = body.lower()
    if any(seq in low for seq in SEQUENTIAL_RUNS):
        return False
    if EXACT_PLACEHOLDER_RE.search(body) or EXACT_PLACEHOLDER_PREFIX_RE.match(body):
        return False
    if cls in WORDY_CHECK_CLASSES and SLUG_BODY_RE.match(body):
        return False
    return True


def extract(text: str, max_candidates: int | None = DEFAULT_MAX_CANDIDATES) -> list[Cand]:
    cands: list[Cand] = []

    def add(s, e, rule, cls, secret, strength, exact_format=False):
        if e - s >= 4:
            cands.append(Cand(s, e, {rule}, cls, secret, strength, exact_format))

    for cls, rx in PREFIX_RE:
        nd = NEEDLES.get(cls)
        if nd and not any(n in text for n in nd):
            continue
        for m in rx.finditer(text):
            add(m.start(), m.end(), "prefix:" + cls, cls, True, 3, is_exact_format_secret(cls, m.group(0)))
    for m in PEM_RE.finditer(text):
        pcls = "ssh_private_key" if "OPENSSH" in m.group(1) else "private_key_pem"
        add(m.start(), m.end(), "pem", pcls, True, 3, is_exact_format_secret(pcls, m.group(0)))
    for m in URL_CRED_RE.finditer(text):
        pw = m.group(2)
        ok = not looks_placeholder(pw) and pw.lower() not in ("pass", "password", "pwd")
        add(m.start(), m.end(), "url_cred", "db_url_with_password", ok, 2)
    low = text.translate(ASCII_LOWER)  # same length as text, so offsets stay valid
    last_end = -1
    for km in KW_RE.finditer(low):
        if km.start() < last_end:
            continue
        m = ASSIGN_TAIL_RE.match(text, km.end())
        if not m:
            continue
        last_end = m.end()
        gi = next(i for i in (1, 2, 3, 4) if m.group(i) is not None)
        v = m.group(gi)
        b = km.start()
        while b > 0 and km.start() - b < 40 and text[b - 1] in KEYCHARS:
            b -= 1
        key = low[b:m.start(gi)]
        if re.search(r"(?i)max_?tokens|tokeni[sz]er|token_?count|num_?tokens|tokens?_used|csrf|token_?type|passwordless|"
                     r"password_?(?:reset|policy|length|hash|confirm|field|label|strength)|auth_?(?:url|uri|type|mode|method|provider|domain)|session_?(?:id_?)?(?:timeout|length|ttl|name)",
                     key):
            continue
        cls = "password_value" if re.search(r"(?i)pass|pwd|kennwort", key) else "generic_api_key"
        add(m.start(gi), m.end(gi), "assign", cls, value_secretish(v), 2)
    for m in HEADER_RE.finditer(text):
        scheme = (m.group(2) or "").lower()
        cls = {"basic": "basic_auth_b64", "bearer": "bearer_token"}.get(scheme, "session_cookie" if "cookie" in m.group(1).lower() else "generic_api_key")
        v = m.group(3)
        add(m.start(3), m.end(3), "header", cls, not looks_placeholder(v) and len(v) >= 12, 2)
    for m in CLI_RE.finditer(text):
        gi = next(i for i in (2, 3, 4) if m.group(i) is not None)
        v = m.group(gi)
        flag = m.group(1)
        if flag in ("-u", "--user") and ":" not in v:
            continue
        if flag == "-p" and not p_is_password(text, m.start(1)):
            continue  # mkdir -p, ssh -p 22, docker -p 8080:80, pytest -p no:x ...
        add(m.start(gi), m.end(gi), "cli", "password_value", value_secretish(v.split(":", 1)[-1]), 2)
    # keyword proximity: value-like tokens up to ~100 chars after a secret keyword (same line or the next line)
    for m in NEAR_KW_RE.finditer(low):
        a0, b0 = m.start(), m.end()
        if (a0 > 0 and (text[a0 - 1] in "-/" or text[a0 - 1].isalnum())) and b0 < len(text) and text[b0] in "-/":
            continue  # keyword inside a path or slug (my-secret-tool, /srv/token-cache/...)
        seg_end = m.end() + 110
        nl = text.find("\n", m.end())
        if nl != -1:
            nl2 = text.find("\n", nl + 1)
            seg_end = min(seg_end, nl2 if nl2 != -1 else len(text))
        k = 0
        passy = bool(PASSY_RE.search(m.group(0)))
        for t in NEAR_TOK_RE.finditer(text, m.end(), seg_end):
            gi = next(i for i in (1, 2, 3, 4, 5) if t.group(i) is not None)
            v = t.group(gi)
            if looks_placeholder(v) or (COMMON_WORD_RE.match(v) and " " not in v and not any(ch.isupper() for ch in v[1:])
                                        and not (passy and re.search(r"\w[\-_.]\w+[\-_.]\w", v))):
                continue
            if re.match(r"^[A-Za-z_][\w.]*\(", v) or v.endswith(":") or re.match(r"(?:self|this|config|cfg|settings|options|opts|args|params|req|request|env)\.", v):
                continue  # code: calls, keys, attribute access
            if not passy and " " not in v and not any(ch.isdigit() for ch in v) and CODEISH_RE.match(v.rstrip(",")):
                continue  # identifiers near weak keywords (token, auth, login)
            if " " in v and len(v.split()) > 6:
                continue
            add(t.start(gi), t.end(gi), "near", "password_value", False, 1)
            k += 1
            if k >= 3:
                break
    for m in CLI_GLUED_RE.finditer(text):
        if not p_is_password(text, m.start(1) - 2):
            continue  # find -print0 / -prune, ssh -p2222 ...
        add(m.start(1), m.end(1), "cli", "password_value", value_secretish(m.group(1)), 2)
    for rx in (PROSE_RE, PROSE_JA_RE):
        for m in rx.finditer(text):
            v = m.group(2)
            if looks_placeholder(v):
                continue
            add(m.start(2), m.end(2), "prose", "password_prose", False, 1)
    for m in TOKEN_RE.finditer(text):
        v = m.group(0).strip(".-_~")
        if len(v) < 16:
            continue
        s = m.start() + m.group(0).find(v)
        if wordy_token(v) or EMAIL_RE.fullmatch(v):
            continue  # file paths, URL paths, job/slug names, model ids, e-mail addresses (not credentials)
        if not (HEXISH.match(v) and len(v) >= 24):
            if shannon(v) < 3.0 or char_classes(v) < 2:
                continue
            if not any(ch.isdigit() for ch in v) and (shannon(v) < 4.2 or len(v) < 20):
                continue  # identifiers, flags, words-with-dashes
        add(s, s + len(v), "entropy", "generic_api_key", entropy_secretish(v), 1)
    # seed phrases: runs of >= 12 BIP39 words
    words = [(m.start(), m.end(), m.group(0)) for m in WORD_RE.finditer(text)]
    run = []
    for i, (s, e, w) in enumerate(words):
        if w in BIP39 and (not run or text[run[-1][1]:s].strip() in ("", ",")) and s - (run[-1][1] if run else s) <= 3:
            run.append((s, e))
        else:
            if len(run) >= 12:
                add(run[0][0], run[-1][1], "bip39", "seed_phrase", True, 3)
            run = [(s, e)] if w in BIP39 else []
    if len(run) >= 12:
        add(run[0][0], run[-1][1], "bip39", "seed_phrase", True, 3)

    # merge overlaps
    cands.sort(key=lambda c: (c.start, -c.end))
    merged: list[Cand] = []
    for c in cands:
        if merged and c.start < merged[-1].end:
            merged[-1].merge(c)
        else:
            merged.append(c)
    if max_candidates is not None and len(merged) > max_candidates:
        raise TooManyCandidatesError(f"segment produced {len(merged)} candidates (cap {max_candidates})")
    return merged


WIN = [160, 80, 96]  # left chars, right chars, max span chars; a model's guard.json can override it


def window(text: str, c: Cand, left=None, right=None, maxspan=None) -> str:
    """Model input: left context, the candidate between markers, right context."""
    left = WIN[0] if left is None else left
    right = WIN[1] if right is None else right
    maxspan = WIN[2] if maxspan is None else maxspan
    span = text[c.start:c.end]
    if len(span) > maxspan:
        span = span[: maxspan * 2 // 3] + " … " + span[-maxspan // 3:]
    l = text[max(0, c.start - left):c.start]
    r = text[c.end:c.end + right]
    return f"{l} [[ {span} ]] {r}"
