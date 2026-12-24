# Changelog

## 0.3.1 — Unreleased (staged)

### Security
- **Fail closed on large multi-message turns (`--cold-chars` default changed from `60000` to `0`).**
  Previously, when a single request contained more than 60,000 unseen characters, messages older than the last `--sync-tail` (4) items in `messages`, `input`, or `contents` were deferred to background scanning and forwarded before scanning. A single agent turn returning more than 4 parallel tool results totaling >60 KB (for example, 6 parallel file reads in OpenAI Chat Completions `messages` or Responses API `input`) could therefore bypass `block`, `redact`, and `ask` modes for earlier tool results.
  Reported responsibly by [Ibnu (ibnu76)](https://github.com/ibnu76).
- All scannable unseen text in a request is now scanned synchronously before forwarding by default across `block`, `redact`, and `ask` modes (short strings under 8 characters, top-level tool definitions, `model`, `metadata.user_id`, and known opaque binary/encrypted fields remain skipped).
- `--cold-chars` remains available as an explicit opt-in (`> 0`), now printing a startup warning in enforcing modes; negative values for `--cold-chars` and `--sync-tail` are rejected.
- **Fail closed above the per-string candidate cap (`5,000` candidates).**
  Previously, candidates beyond the first 5,000 in a single string were silently dropped and the incomplete result was cached. Exceeding 5,000 candidates in one string now raises `TooManyCandidatesError` (HTTP 502 refusal in `block`, `redact`, and `ask`; request forwarded with an error logged in `observe`; incomplete scans are never cached).
- **Bumped `RULES_VERSION` (`2026-12-24.1`)** so scan caches written by earlier versions are never reused.
- **Narrowed opaque-field and schema skips.**
  Only known opaque binary/encrypted shapes (base64 image/document/audio sources, Gemini non-text `inlineData`, thinking/reasoning signatures and encrypted reasoning blocks) are skipped instead of any field named `data`, `signature`, or `encrypted_content`; readable text in Anthropic text documents, Gemini `functionResponse.response.data`, and tool-call arguments is now scanned. `input_schema` is skipped only inside top-level `tools` definitions, not inside messages.
- **Hardened JSON and HTTP body scanning.**
  JSON object key names are now scanned (refused with HTTP 400 on a match across `block`, `redact`, and `ask`, since redaction cannot rewrite key names; logged in `observe`, without storing secret key names in logs or block messages). JSON objects with duplicate keys are rejected as unscannable. Non-empty unscannable bodies are now refused in enforcing modes regardless of HTTP method (`GET`, `HEAD`, `OPTIONS`, `DELETE`, `POST`, `PUT`, etc.).

### Upgrading
- **Restart the guard after upgrading** so the running background service picks up the new version and defaults (for example, `systemctl --user restart llm-secret-guard.service` on Linux, `launchctl kickstart -k gui/$(id -u)/io.decisionmodels.llm-secret-guard` on macOS, or restart your manual `secret-guard run` process).

## 0.3.0 — 2026-12-07

- Added `secret-guard setup`, `secret-guard status`, and `secret-guard setup --undo` for 15 coding agents.

## 0.2.0 — 2026-12-05

- Model v0.2, salted HMAC scan cache, failure-behaviour hardening, and pattern/tokenizer fixes.
