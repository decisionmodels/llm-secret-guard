# Changelog

## 0.3.1 — Unreleased (staged)

### Security
- **Fail closed on large multi-message turns (`--cold-chars` default changed from `60000` to `0`).**
  Previously, when a single request contained more than 60,000 unseen characters, messages older than the last `--sync-tail` (4) items in `messages`, `input`, or `contents` were deferred to background scanning and forwarded before scanning. A single agent turn returning more than 4 parallel tool results totaling >60 KB (for example, 6 parallel file reads in OpenAI Chat Completions `messages` or Responses API `input`) could therefore bypass `block`, `redact`, and `ask` modes for earlier tool results.
- All unseen text is now scanned synchronously before forwarding by default across `block`, `redact`, and `ask` modes.
- `--cold-chars` remains available as an explicit opt-in (`> 0`), now printing a startup warning in enforcing modes; negative values for `--cold-chars` and `--sync-tail` are rejected.
- Credit: `[PENDING REPORTER CONFIRMATION — replace before release]`.

## 0.3.0 — 2026-12-07

- Added `secret-guard setup`, `secret-guard status`, and `secret-guard setup --undo` for 15 coding agents.

## 0.2.0 — 2026-12-05

- Model v0.2, salted HMAC scan cache, failure-behaviour hardening, and pattern/tokenizer fixes.
