# Changelog

## 0.3.2 — Unreleased (staged)

### Security
- **Stop the model from overruling exact, unambiguous key formats (`KNOWN_FORMAT_FLOOR = 1.0`).**
  Previously (`KNOWN_FORMAT_FLOOR = 0.0`), the ONNX model could suppress exact vendor key formats (`AKIA`, `ghp_`, `sk-proj-`, `sk-ant-`, `AIza`, `sk_live_`, etc.) and private key blocks in noisy or sparse contexts such as CSV files containing UUIDs, JSON fields, tool-call argument strings, bare strings, file paths, `note=K` assignments, or URL paths. Unambiguous, non-placeholder vendor formats and PEM/OpenSSH/PGP private key blocks (including unencrypted OpenSSH ed25519/RSA keys, JSON-escaped `\n`/`\r`/`\t` PEM bodies, passphrase-protected PKCS#1 blocks with `Proc-Type:`/`DEK-Info:` headers, and PGP private key blocks with armor headers) now carry `exact_format = True` and are floored to `1.0` so the model cannot overrule them, while generic high-entropy tokens, JWTs, BIP39 word runs, Discord tokens, official documentation samples (including AWS, Stripe, GitHub `gho_`, and Azurite emulator samples), and obvious placeholders remain model-scored to avoid false alarms on benign docs, fixtures, and hashes. Allowlisting (`llm-secret-guard allow <fp>`) continues to override the floor for the matched finding fingerprint (which covers the matched span and can vary by surrounding context).
- **Broadened exact-format matching for modern keys, escaped/URL-encoded boundaries, and hyphen-capable formats.**
  Added a prefixed rule for modern OpenAI keys (`sk-proj-`, `sk-svcacct-`, `sk-admin-`) without the legacy `T3BlbkFJ` marker, widened AWS access key IDs from `[A-Z2-7]{16}` to `[A-Z0-9]{16}` (keeping digitless `ASIA` all-caps words model-scored), accepted bare keys directly after escaped line breaks (`\n`, `\r`, `\t`, as in OpenAI tool-call argument JSON strings) or URL-encoded `%XX` escapes, and replaced trailing `\b` with `(?![A-Za-z0-9])` on fixed-length hyphen-capable patterns (`gcp_api_key`, `gitlab_token`, `telegram_bot_token`, `sendgrid_key`) so both keys ending in `-` and keys followed by `-` (such as `/backup/<key>-old`) match reliably.
- **Bumped `RULES_VERSION` (`2026-12-27.1`)** so cached `"no findings"` entries written by `0.3.1` or earlier cannot keep hiding exact-format keys after upgrading.

### Upgrading
- **Restart the guard after upgrading** so the running background service picks up `0.3.2` and the new cache version (`2026-12-27.1`).

## 0.3.1 — 2026-12-27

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
  Only known opaque binary/encrypted shapes are skipped (base64 image, document, audio, and video sources including OpenAI `file.file_data` / `input_file.file_data` / `image_generation_call.result` / `computer_screenshot` / `input_audio` / `audio_url` / `video_url`, Gemini non-text `inlineData`, MCP `image`/`audio`/`blob` binary resources, and encrypted thinking, reasoning, compaction, web search, code execution, advisor, and Gemini `thoughtSignature` / `extra_content.google.thought_signature` blobs matching strict base64/base64url alphabets) instead of any field named `data`, `signature`, or `encrypted_content`. Text MIME types (`data:text/...`, `text/*`, JSON/XML) and readable text (including `NAME=value` assignments without spaces) in any of these fields, as well as Anthropic text documents, Gemini `functionResponse.response.data`, and tool-call arguments, are always scanned. `input_schema` is skipped only inside top-level `tools` definitions, not inside messages.
- **Hardened JSON and HTTP body scanning.**
  JSON object key names are now scanned (refused with HTTP 400 on a match across `block`, `redact`, and `ask`, since redaction cannot rewrite key names; logged in `observe`, without storing secret key names in logs or block messages). JSON objects with duplicate keys are rejected as unscannable. Non-empty unscannable bodies are now refused in enforcing modes regardless of HTTP method (`GET`, `HEAD`, `OPTIONS`, `DELETE`, `POST`, `PUT`, etc.).

### Upgrading
- **Restart the guard after upgrading** so the running background service picks up the new version and defaults (for example, `systemctl --user restart llm-secret-guard.service` on Linux, `launchctl kickstart -k gui/$(id -u)/io.decisionmodels.llm-secret-guard` on macOS, or restart your manual `secret-guard run` process).

## 0.3.0 — 2026-12-07

- Added `secret-guard setup`, `secret-guard status`, and `secret-guard setup --undo` for 15 coding agents.

## 0.2.0 — 2026-12-05

- Model v0.2, salted HMAC scan cache, failure-behaviour hardening, and pattern/tokenizer fixes.
