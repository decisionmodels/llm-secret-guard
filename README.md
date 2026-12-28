# Secret Guard (`llm-secret-guard`)

by [Decision Models](https://decisionmodels.io/secret-guard) · free and open source (MIT) · model on [Hugging Face](https://huggingface.co/decisionmodels/llm-secret-guard)

A local proxy that checks what a coding agent is about to send to a model provider, and catches API keys, tokens, passwords, connection strings, private keys and seed phrases before they leave your machine. All example values in this document are fake.

## What it does

llm-secret-guard runs on `127.0.0.1`. You point a coding agent's base URL at it. Before each request goes on to the provider, the guard reads the request body and looks for secrets. Depending on the mode, it logs, blocks, redacts or asks you. The agent talks plain HTTP to the guard and the guard talks HTTPS to the provider, so no TLS interception or custom certificate is needed.

Detection has two layers. Pattern rules find candidate strings. A small local model (ONNX, CPU, fine-tuned from jhu-clsp/mmBERT-small) decides whether a candidate is a real secret or a look-alike such as a hash, a placeholder, a path or a documentation example. For unambiguous, non-placeholder vendor key formats and PEM/OpenSSH/PGP private keys (such as AWS `AKIA`/`ASIA`/`ABIA`/`ACCA` — with digitless `ASIA` all-caps words remaining model-scored — GitHub `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`, OpenAI `sk-proj-`/`sk-svcacct-`/`sk-admin-` and `T3BlbkFJ`, Anthropic `sk-ant-`, GCP `AIza`, Stripe, Slack, Hugging Face, OpenRouter, Groq, xAI, GitLab, SendGrid, Telegram, npm, PyPI, and Azure connection strings), a score floor (`KNOWN_FORMAT_FLOOR = 1.0`) prevents the model from overruling an exact key format in sparse or noisy contexts such as bare tokens, JSON (including escaped `\n`/`\r`/`\t` breaks), URL-encoded strings (`%XX`), paths, or CSV lines with UUIDs. Obvious placeholders and official documentation samples, as well as generic high-entropy strings, JWTs, and BIP39 word runs, remain model-scored. Agents resend the whole conversation every turn, so the guard scans only text it has not seen before.

Measured on our held-out synthetic test (details in the model card): the model (version 0.2) catches 95.7 % of the secrets, flags 0.6 % of the look-alikes and blocks 1.7 % of secret-free documents. gitleaks 8.30 with default rules, on the same test, catches 58.1 %, flags 2.2 % of look-alikes and blocks 5.0 % of secret-free documents. The test data is synthetic, so expect lower numbers on real traffic (see Limits).

## Quick start (about a minute)

Needs Python 3.10 to 3.14 and [pipx](https://pipx.pypa.io/) (or [uv](https://docs.astral.sh/uv/)). Tested on Linux x86-64 and macOS arm64 (fresh machines). If your default Python is newer than 3.14, use `pipx install --python 3.12 ...` (onnxruntime has no build for it yet). Windows: untested.

```
pipx install llm-secret-guard
secret-guard setup        # finds your coding agents, shows what it will change, asks, then writes (with backups)
secret-guard status       # which agents are guarded, which are not, which cannot be
```

**Use version 0.3.2 or newer.** 0.3.1 and 0.3.2 fix security gaps in which a secret could pass the guard unseen (see [CHANGELOG.md](CHANGELOG.md)). `pipx list` shows your version. To update, run `pipx upgrade llm-secret-guard` (or `uv tool upgrade llm-secret-guard`), then restart the guard. If you installed from a Git tag, run `pipx install --force llm-secret-guard` once to switch to the PyPI releases.

`setup` downloads the model (300 MB from Hugging Face, about 25 s at 100 Mbit/s, SHA-256 verified), points each agent it finds at the guard (see [Agents](#agents)), and sets up a login service so the guard keeps running (systemd user service on Linux, LaunchAgent on macOS; elsewhere it tells you how to start it). `secret-guard setup --dry-run` only shows the plan. `secret-guard setup --undo` restores every file it changed. Restart agents that were already running.

The guard starts in `observe` mode: it logs what it would flag and never stops a request. `secret-guard log` shows what was flagged (class and location, never the value). Look at the log for a few days, then switch with `secret-guard setup --mode block --yes` (or `redact`, `ask`).

`secret-guard` and `llm-secret-guard` are the same command. To try the scanner without an agent: `secret-guard scan FILE...` checks files locally and prints class and line, never values.

The package is on PyPI as [llm-secret-guard](https://pypi.org/project/llm-secret-guard/) (published by the `decisionmodels` account). With uv: `uv tool install llm-secret-guard`. With pip, inside a virtual environment: `pip install llm-secret-guard`. From source (needs git): `pipx install git+https://github.com/decisionmodels/llm-secret-guard`. Other package names that look similar are not ours.

Without setup, by hand: `llm-secret-guard fetch-model`, then `llm-secret-guard run --mode observe &` (listens on 127.0.0.1:8787), then point one agent at it, for example `export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic` for Claude Code.

## Install details

`fetch-model` downloads the model files (`model.onnx`, `tokenizer.json`, `prefilter.npz`, `guard.json`, `NOTICE.txt`) from [huggingface.co/decisionmodels/llm-secret-guard](https://huggingface.co/decisionmodels/llm-secret-guard), pinned to one commit, to `~/.config/llm-secret-guard/model/`, and checks each against the SHA-256 manifest shipped in the package. SHA-256 of `model.onnx`: `261b43c7b2c32095f96e36721f1c4c952d60c69c112fb4210421a1b47f13faa2`. To check by hand: `sha256sum ~/.config/llm-secret-guard/model/model.onnx`. Offline machines: copy the files and use `fetch-model --from DIR`.

**Without the model the guard runs pattern-only** and prints `model=patterns only` at start-up. Pattern-only mode over-blocks normal agent traffic (in our tests it blocked the clean first requests of both tested agents, because their system prompts contain many ids and names). It is not suitable for block mode. Use it only to try out observe mode.

Tested versions: Python 3.12.3, aiohttp 3.14.5, onnxruntime 1.32.0, tokenizers 0.23.3, numpy 2.5.5, zstandard 0.26.0 on Linux x86-64. Python 3.10 to 3.14. `zstandard` is needed only for zstd-compressed request bodies (used by Codex with ChatGPT login).

## Agents

`secret-guard setup` changes the agent's own user-level config files and only the settings that decide where model requests go: the provider base URL, or for Codex a provider entry that points at the guard. Other settings keep their values, and API keys are never copied or changed. YAML, TOML, `.env` and shell-profile files are edited line by line, so formatting and comments are kept. JSON files are written back with the same values, though their formatting can change. Setup also writes the guard's own `~/.config/llm-secret-guard/config.json` and the login service file. Before writing it backs up each file byte for byte (`~/.config/llm-secret-guard/setup/backups/`, mode 0600; the backups can contain the keys that were already in those files). `--undo` puts each file back. If an agent rewrote its own JSON config after setup, undo takes out only setup's own setting. If you changed setup's setting yourself, undo leaves that file alone and tells you (`--undo --force` restores the backup anyway). Files with comments (JSONC, JSON5) are not rewritten: setup prints the exact line to add instead.

"Tested" means: on Linux, setup configured a real installed client, which then answered a normal prompt through the guard, and a prompt with a planted fake key was blocked before it left the machine; undo restored the config byte for byte. The status column names the provider the test used. Other providers of the same agent are configured from the agent's documentation and source, but were not run.

| Agent | Status | What setup writes |
|---|---|---|
| Claude Code (CLI and IDE extensions) | tested (Anthropic API; subscription login tested in 0.2) | `~/.claude/settings.json`: `env.ANTHROPIC_BASE_URL` |
| Codex CLI | tested with API key (OpenAI); ChatGPT login configured, untested | `~/.codex/config.toml`: `model_provider = "guarded"` and a `[model_providers.guarded]` table (HTTP, no WebSocket) |
| OpenCode | tested (OpenAI) | `opencode.json(c)`: `provider.<id>.options.baseURL` |
| Kilo Code CLI | tested (OpenAI) | `kilo.json(c)`: `provider.<id>.options.baseURL` |
| pi | tested (OpenAI) | `~/.pi/agent/models.json`: `providers.<id>.baseUrl` |
| Cline CLI | tested (OpenAI-compatible) | `~/.cline/data/settings/providers.json`: `baseUrl` of the active provider |
| Continue (CLI and IDE) | tested (OpenAI, `cn` CLI) | `~/.continue/config.yaml`: `apiBase` per model |
| Goose | tested (OpenAI) | `~/.config/goose/config.yaml`: `OPENAI_HOST` + `OPENAI_BASE_PATH` (Anthropic: `ANTHROPIC_HOST`) |
| Aider | tested (OpenAI) | `~/.aider.conf.yml`: `openai-api-base` (Anthropic: `set-env` `ANTHROPIC_API_BASE`) |
| Gemini CLI (API key) | tested | `~/.gemini/.env`: `GOOGLE_GEMINI_BASE_URL` |
| GitHub Copilot CLI with your own key (BYOK) | tested (OpenAI) | your `COPILOT_PROVIDER_BASE_URL` line in the shell profile, or `~/.copilot/providers.json` |
| Hermes agent | tested (custom OpenAI-compatible provider) | `~/.hermes/config.yaml`: `model.base_url` |
| OpenClaw | tested (OpenAI) | `~/.openclaw/openclaw.json`: `models.providers.<id>.baseUrl` |
| Zed (your own API keys) | configured, untested | `settings.json`: `language_models.<provider>.api_url` (with comments: prints the snippet) |
| Roo Code, Cline VS Code extension | manual | their settings live in VS Code's internal storage: set the custom base URL in the provider settings to the address `setup` prints |
| Cursor, Windsurf, GitHub Copilot's hosted models in the editor, Amp, hosted Zed models | cannot be guarded | the vendor's servers make the model request, so a local address cannot be set |

Known gaps:
- **Logins that go to a vendor backend.** OpenCode and pi with a ChatGPT login, and Gemini CLI with a Google login, send requests to the vendor's own endpoint; setup and `status` report these instead of showing them as guarded.
- **Gemini CLI** reads `~/.gemini/.env` only in folders you marked as trusted; in an untrusted folder, or when a project `.env` sets the same variable, its requests go directly to Google.
- **Shell variables win.** If your shell exports a base URL (for example `ANTHROPIC_BASE_URL` or `OPENAI_HOST`), that value can override the file setup wrote (`status` warns about this for Claude Code).
- **Windows and macOS** config paths are implemented from each agent's documentation; the tests ran on Linux.
- **Project-level config** (a repository's own settings file) is not changed. Set the base URL in your user-level settings, not in a repository's project settings: a repository that can set this variable can send your traffic to its own server.

Routes of the guard: `/anthropic`, `/openai`, `/chatgpt`, `/gemini`, `/openrouter`, `/chutes`. A provider that is not built in is added by setup as a custom upstream in `~/.config/llm-secret-guard/config.json` and reached as `http://127.0.0.1:8787/u/<name>/...`; by hand: `llm-secret-guard run --upstream name=https://host/base`. `llm-secret-guard env` prints the settings for doing it by hand.

## Modes

Set with `run --mode`. The default is `observe`.

| Mode | A request with a finding | Note |
|---|---|---|
| `observe` | Forwarded unchanged; the finding is logged. Scanning runs in the background, so observe never delays or stops a request. | Start here. |
| `block` | Not forwarded. The agent gets an error naming the secret class and location, in the provider's own error format. Most agents show it to you. | A false alarm stops your work: see Limits. |
| `redact` | Forwarded with the value replaced by `[REDACTED:class:abc123]`. The marker is the same every turn, so the provider's prompt cache keeps working. | The model sees the marker and may be confused by it, and the agent can write the marker into files it edits. Check code the agent produced after a redaction. |
| `ask` | Held until you approve with `POST /_guard/approve/<request id>` (id and run token are printed on stderr). After 60 s (`--ask-timeout`) it is blocked. | |

## Failure behaviour

- **block, redact, ask fail closed.** If the scanner raises an error — including when a single string produces more than 5,000 candidates (`TooManyCandidatesError`) — the guard answers HTTP 502 with `llm-secret-guard: scanner error, request not sent`, nothing is forwarded, and the incomplete scan is never cached. All scannable unseen text in a request (including JSON object key names; see Limits for skipped fields) is scanned synchronously before forwarding (`--cold-chars 0` by default); setting `--cold-chars N` (`N > 0`) is an explicit opt-in that defers messages older than `--sync-tail` to background scanning when unseen text exceeds `N` characters and prints a startup warning because it weakens enforcement. In `redact` mode, a finding inside a JSON object key name is refused with HTTP 400 because redaction cannot rewrite key names safely.
- **A non-empty body that cannot be scanned** (unknown content encoding, not JSON, duplicate JSON object keys, over the size limit) is refused with HTTP 400 or 413 and `request body could not be scanned, not sent`, regardless of HTTP method (`GET`, `DELETE`, `HEAD`, `OPTIONS`, `POST`, `PUT`, etc.). Empty bodies pass as usual. With `--allow-unscannable` such bodies are forwarded with a warning in the log instead.
- **observe always forwards.** A scan error (including exceeding the 5,000-candidate cap) or unscannable body is logged without secret values, never cached as clean, and never affects the request.
- If the guard itself is not running, the agent cannot reach the provider (the base URL points at a dead port). That is a safe failure but it stops your work. `setup` installs a login service to avoid this; `secret-guard status` shows whether the guard is running, and `secret-guard setup --undo` takes the agents off the guard. After upgrading the package, restart the guard service (or your manual `secret-guard run` process) so the new version takes effect.

## Privacy

- The guard listens on `127.0.0.1` only. It sends nothing except the request you were already sending, to the provider you chose, with your own headers. There is no telemetry, no update check and no cloud call for detection. It does not test found keys against any provider.
- **What the log stores** (`~/.config/llm-secret-guard/guard.log.jsonl`, read with `llm-secret-guard log`): time, upstream, path, mode, action, scan time, and for each finding the secret class, JSON path, score, the key name in front of the value (for example `API_KEY`), the value's shape (length, character classes) and a 12-hex salted HMAC fingerprint. It does not store the secret value or the request body.
- **Key names come from your text** (up to 40 characters before the value) and are written to the log, the console and block messages. In rare cases a key name can itself contain sensitive text.
- The fingerprint is an HMAC with a random salt in `~/.config/llm-secret-guard/salt`, so it cannot be matched across machines. The scan cache stores salted HMAC keys of text segments, offsets, class, score and fingerprint, no text.
- Log, cache and salt files are created with mode 0600, their directory with 0700.
- **`--explain` is a debug option** (hidden from `--help`). It stores 40 characters of context before each finding in the log, with every candidate masked. That context is part of your prompt and can contain names, paths or other secrets the guard did not flag. Do not leave it on.
- **Local access.** The `/_guard/` endpoints accept only requests with Host `127.0.0.1` or `localhost`, and approvals need the per-run token. On a shared machine, other local users can still reach the loopback port and send requests through the guard; do not run it on a machine with untrusted local users.

## Allowlisting

The block message contains the finding's fingerprint (computed over the matched span, so the same key in different surrounding contexts can have different fingerprints). To stop flagging that finding:

```
llm-secret-guard allow 3fa9c01b22de "docs example"
```

This appends to `~/.config/llm-secret-guard/allow.txt`; restart the guard to apply it. `llm-secret-guard scan FILE...` checks files locally and prints class and line, never values.

## Limits

- **This protects against accidents, not against a determined exfiltrator.** An agent steered by prompt injection, or a user, can encode a secret in a way the guard does not recognise, and a shell-capable agent can still run `curl` or `git push`.
- **Training data is synthetic.** All training and test secrets were generated in real formats; none is real. Numbers on your traffic will differ.
- **Real-traffic false alarms.** Our evidence comes from offline replays of our own coding-agent transcripts, not from live use. Replaying 10.7 MB gave 0.47 flags per MB; an older, held-out week of 10.7 MB gave 2.5 per MB. We count every flag as a false alarm because we did not look at any value; judged only by masked context, about 1.6 per MB in the held-out week had no secret context at all (public wallet addresses, URLs with query strings, hashes, paths), while the rest sat in secret-shaped code such as `KEY = "..."` or an `Authorization:` header and may be test fixtures or real secrets. The first replay is the one whose false alarms the v0.2 hard negatives were designed from, so it is optimistic; the held-out week was not used for any design decision. A live observe trial on our own agents produced almost no traffic and says nothing about false alarms. Version 0.1 as built raised 23.7 flags per MB on the same replay. About 16.7 of these came from a scoring bug: the tokenizer file carried padding settings, so in batched model calls short candidates were scored with pad tokens as input (fixed in 0.2; batched and single scores are now identical, with a regression test). The rest came from file paths, URL paths, slugs, hashes and words after "password", which version 0.2 addresses. Your own code and prompts may trigger other false alarms. Run observe mode first.
- **Known weak spots.** Identifiers that contain words like "secret", "token" or "key" (job names, branch names, skill names) were a blind spot of an earlier model and are the reason for extra training data: flagged on the identifier evaluation set (held out from training): 0.0 %. UUIDs and random slugs are ambiguous. Generic high-entropy keys without a distinctive vendor prefix remain model-scored (so a bare random 40-character token without secret context can still be missed, because flooring generic strings would cause heavy false alarms on hashes and IDs). Conversely, because unambiguous non-placeholder vendor key formats are floored (`KNOWN_FORMAT_FLOOR = 1.0`), a synthetic test fixture that uses a real vendor prefix with random high-entropy characters and no placeholder cue (such as `example`, `dummy`, repeated characters, or sequential digits) will be flagged even in docs or tests unless allowlisted by finding fingerprint with `llm-secret-guard allow <fp>`. Other languages and file types are untested.
- **Obfuscation.** Recall on split, line-wrapped, base64 and spaced secrets: 94.7 % / 93.4 % / 95.5 % / 77.4 %. Encodings outside the training set are missed.
- **Only what passes through the proxy.** Tools whose model calls are made by the vendor's servers (Cursor, Windsurf, hosted Copilot models) cannot be guarded at all. An agent's own login, telemetry or update calls may bypass the base URL, and so does anything an agent sends with `curl`, `git` or other tools. Short strings (under 8 characters), top-level tool definitions (`tools`), `model`, `metadata.user_id`, and known opaque binary/encrypted API fields matching strict base64/base64url alphabets (base64 image, document, audio, and video payloads such as Anthropic base64 `source`, Gemini non-text `inlineData`, MCP `image`/`audio`/`blob` binary blocks, OpenAI `file.file_data` / `input_file.file_data` / `image_generation_call.result` / `image_url` / `computer_screenshot` / `input_audio` / `audio_url` / `video_url`, and encrypted thinking, reasoning, `compaction`/`compaction_summary`, `web_search_result`/`web_search_result_location`, `encrypted_code_execution_result`, `advisor_redacted_result`, and Gemini `thoughtSignature` / `extra_content.google.thought_signature` blobs) are skipped; text MIME types (`data:text/...`, `text/*`, JSON/XML) and readable text (including `NAME=value` text) in any of these fields, or in `data`, `signature`, `encrypted_content`, or `input_schema` inside messages, are scanned.
- **Not a data-loss-prevention system.** It looks for credentials, not personal data, source code or business documents.
- **Redact markers can end up in code** the agent writes (see Modes).
- **Speed.** The model costs about 41 to 46 ms per unseen candidate on 4 CPU threads (server under load), and synchronous scanning runs on the proxy event loop. On a laptop (Intel i9-13900H, 4 threads) a normal warm agent turn added 1.4 to 4.1 ms (p50) with the previous model version (version 0.2 has the same architecture and fewer candidates per turn; in the replay the median message scan fell from 53 ms to 9 ms on a server; not re-measured on a laptop); on a server 3 to 9 ms. A turn whose new text has a handful of candidates takes about 50 to 300 ms. The first sight of a large normal conversation takes roughly 0.2 to 9.7 s for 20 to 800 KB because all scannable unseen text is scanned synchronously before forwarding (`--cold-chars 0` by default, so enforcing modes fail closed even when one turn adds many parallel tool results). A single string packed with thousands of unseen candidates (such as a large lockfile or hash list) takes much longer — up to ~200 s near the 5,000-candidate cap — and strings exceeding 5,000 candidates fail closed immediately with HTTP 502 in enforcing modes rather than silently dropping candidates or stalling the proxy indefinitely. Subsequent turns scan only new text. If you explicitly accept skipping synchronous checks on older messages when attaching to an already-long thread, you can opt in with `--cold-chars N` (for example `60000`) and `--sync-tail 4`; the guard prints a startup warning in `block`, `redact` and `ask` modes because any turn that adds more than `--sync-tail` new messages above `N` unseen characters would have earlier messages scanned only in the background.
- **Log growth.** Log and cache files rotate at 50 MB (one older `.1` file is kept).

## Security contact

Report vulnerabilities and bypasses to info@decisionmodels.io (see SECURITY.md). Please do not open a public issue for a bypass before we had a chance to look at it.

## Licence

MIT, © 2026 productivity-boost.com Betriebs UG (haftungsbeschränkt) & Co. KG (Decision Models). The decision model is fine-tuned from jhu-clsp/mmBERT-small (MIT); see the model card for the notice.
