# Secret Guard (`llm-secret-guard`)

by [Decision Models](https://decisionmodels.io/secret-guard) · free and open source (MIT) · model on [Hugging Face](https://huggingface.co/decisionmodels/llm-secret-guard)

A local proxy that checks what a coding agent is about to send to a model provider, and catches API keys, tokens, passwords, connection strings, private keys and seed phrases before they leave your machine. All example values in this document are fake.

## What it does

llm-secret-guard runs on `127.0.0.1`. You point a coding agent's base URL at it. Before each request goes on to the provider, the guard reads the request body and looks for secrets. Depending on the mode, it logs, blocks, redacts or asks you. The agent talks plain HTTP to the guard and the guard talks HTTPS to the provider, so no TLS interception or custom certificate is needed.

Detection has two layers. Pattern rules find candidate strings. A small local model (ONNX, CPU, fine-tuned from jhu-clsp/mmBERT-small) decides whether a candidate is a real secret or a look-alike such as a hash, a placeholder, a path or a documentation example. Agents resend the whole conversation every turn, so the guard scans only text it has not seen before.

Measured on our held-out synthetic test (details in the model card): the model (version 0.2) catches 95.7 % of the secrets, flags 0.6 % of the look-alikes and blocks 1.7 % of secret-free documents. gitleaks 8.30 with default rules, on the same test, catches 58.1 %, flags 2.2 % of look-alikes and blocks 5.0 % of secret-free documents. The test data is synthetic, so expect lower numbers on real traffic (see Limits).

## Quick start (about a minute)

Needs Python 3.10 or newer, git and [pipx](https://pipx.pypa.io/) (or [uv](https://docs.astral.sh/uv/)). Tested on Linux x86-64; macOS should work but is untested.

```
pipx install git+https://github.com/decisionmodels/llm-secret-guard
llm-secret-guard fetch-model             # 300 MB from Hugging Face (about 25 s at 100 Mbit/s), SHA-256 verified
llm-secret-guard run --mode observe &    # listens on 127.0.0.1:8787, logs what it would flag
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic
claude                                   # use Claude Code as usual
```

`llm-secret-guard log` shows what was flagged (class and location, never the value). `llm-secret-guard env` prints the settings for other agents (see Client setup). Look at the log for a few days, then switch to `--mode block`, `redact` or `ask` when the findings look right for your work.

To try it without an agent: `llm-secret-guard scan FILE...` checks files locally and prints class and line, never values.

With uv: `uv tool install git+https://github.com/decisionmodels/llm-secret-guard`. Install from this repository for now. A PyPI release will be announced in this README; until then, do not install a package of this name from any other source.

## Install details

`fetch-model` downloads the model files (`model.onnx`, `tokenizer.json`, `prefilter.npz`, `guard.json`, `NOTICE.txt`) from [huggingface.co/decisionmodels/llm-secret-guard](https://huggingface.co/decisionmodels/llm-secret-guard), pinned to one commit, to `~/.config/llm-secret-guard/model/`, and checks each against the SHA-256 manifest shipped in the package. SHA-256 of `model.onnx`: `261b43c7b2c32095f96e36721f1c4c952d60c69c112fb4210421a1b47f13faa2`. To check by hand: `sha256sum ~/.config/llm-secret-guard/model/model.onnx`. Offline machines: copy the files and use `fetch-model --from DIR`.

**Without the model the guard runs pattern-only** and prints `model=patterns only` at start-up. Pattern-only mode over-blocks normal agent traffic (in our tests it blocked the clean first requests of both tested agents, because their system prompts contain many ids and names). It is not suitable for block mode. Use it only to try out observe mode.

Tested versions: Python 3.12.3, aiohttp 3.14.5, onnxruntime 1.32.0, tokenizers 0.23.3, numpy 2.5.5, zstandard 0.26.0 on Linux x86-64. Python 3.10 or newer. `zstandard` is needed only for zstd-compressed request bodies (used by Codex with ChatGPT login).

## Client setup

| Client | Status | Setting |
|---|---|---|
| Claude Code (API key or subscription login) | tested | `export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic` |
| OpenCode (OpenAI-compatible provider) | tested | in `opencode.json`, per provider: `"options": { "baseURL": "http://127.0.0.1:8787/openai/v1" }` |
| Codex CLI | documented to work, untested here | `~/.codex/config.toml`: `model_provider = "guarded"`, then a `[model_providers.guarded]` table with `base_url = "http://127.0.0.1:8787/chatgpt"` (API-key users: `.../openai/v1`), `wire_api = "responses"`, `requires_openai_auth = true`. Codex may use a WebSocket transport, which the proxy does not pass through. |
| Aider | untested, base URL documented | `export OPENAI_API_BASE=http://127.0.0.1:8787/openai/v1` |
| Gemini CLI (API-key mode) | untested, base URL documented | `export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8787/gemini` |
| Cline, Kilo, Continue, Goose, Zed (own keys), Copilot BYOK, Amp | untested, base URL documented | set the tool's OpenAI-compatible or Anthropic base URL to the matching route |
| Cursor, Windsurf, hosted Copilot models, hosted Zed models | not possible | the vendor's servers make the request, so a local address cannot work |

Built-in routes: `/anthropic`, `/openai`, `/chatgpt`, `/gemini`, `/openrouter`, `/chutes`. Of these, only `/anthropic` and an OpenAI-compatible provider through `/openai` were tested. For any other OpenAI-compatible provider: `llm-secret-guard run --upstream name=https://host/base`, then use `http://127.0.0.1:8787/u/name/...`.

Set the base URL in your user-level settings, not in a repository's project settings: a repository that can set this variable can send your traffic to its own server.

## Modes

Set with `run --mode`. The default is `observe`.

| Mode | A request with a finding | Note |
|---|---|---|
| `observe` | Forwarded unchanged; the finding is logged. Scanning runs in the background, so observe never delays or stops a request. | Start here. |
| `block` | Not forwarded. The agent gets an error naming the secret class and location, in the provider's own error format. Most agents show it to you. | A false alarm stops your work: see Limits. |
| `redact` | Forwarded with the value replaced by `[REDACTED:class:abc123]`. The marker is the same every turn, so the provider's prompt cache keeps working. | The model sees the marker and may be confused by it, and the agent can write the marker into files it edits. Check code the agent produced after a redaction. |
| `ask` | Held until you approve with `POST /_guard/approve/<request id>` (id and run token are printed on stderr). After 60 s (`--ask-timeout`) it is blocked. | |

## Failure behaviour

- **block, redact, ask fail closed.** If the scanner raises an error, the guard answers HTTP 502 with `llm-secret-guard: scanner error, request not sent`, and nothing is forwarded.
- **A body that cannot be scanned** (unknown content encoding, not JSON, over the size limit) is refused with HTTP 400 or 413 and `request body could not be scanned, not sent`. With `--allow-unscannable` such bodies are forwarded with a warning in the log instead.
- **observe always forwards.** An error in the scan is logged and never affects the request.
- If the guard itself is not running, the agent cannot reach the provider (the base URL points at a dead port). That is a safe failure but it stops your work.

## Privacy

- The guard listens on `127.0.0.1` only. It sends nothing except the request you were already sending, to the provider you chose, with your own headers. There is no telemetry, no update check and no cloud call for detection. It does not test found keys against any provider.
- **What the log stores** (`~/.config/llm-secret-guard/guard.log.jsonl`, read with `llm-secret-guard log`): time, upstream, path, mode, action, scan time, and for each finding the secret class, JSON path, score, the key name in front of the value (for example `API_KEY`), the value's shape (length, character classes) and a 12-hex salted HMAC fingerprint. It does not store the secret value or the request body.
- **Key names come from your text** (up to 40 characters before the value) and are written to the log, the console and block messages. In rare cases a key name can itself contain sensitive text.
- The fingerprint is an HMAC with a random salt in `~/.config/llm-secret-guard/salt`, so it cannot be matched across machines. The scan cache stores salted HMAC keys of text segments, offsets, class, score and fingerprint, no text.
- Log, cache and salt files are created with mode 0600, their directory with 0700.
- **`--explain` is a debug option** (hidden from `--help`). It stores 40 characters of context before each finding in the log, with every candidate masked. That context is part of your prompt and can contain names, paths or other secrets the guard did not flag. Do not leave it on.
- **Local access.** The `/_guard/` endpoints accept only requests with Host `127.0.0.1` or `localhost`, and approvals need the per-run token. On a shared machine, other local users can still reach the loopback port and send requests through the guard; do not run it on a machine with untrusted local users.

## Allowlisting

The block message contains the value's fingerprint. To stop flagging that one value:

```
llm-secret-guard allow 3fa9c01b22de "docs example"
```

This appends to `~/.config/llm-secret-guard/allow.txt`; restart the guard to apply it. `llm-secret-guard scan FILE...` checks files locally and prints class and line, never values.

## Limits

- **This protects against accidents, not against a determined exfiltrator.** An agent steered by prompt injection, or a user, can encode a secret in a way the guard does not recognise, and a shell-capable agent can still run `curl` or `git push`.
- **Training data is synthetic.** All training and test secrets were generated in real formats; none is real. Numbers on your traffic will differ.
- **Real-traffic false alarms.** Our evidence comes from offline replays of our own coding-agent transcripts, not from live use. Replaying 10.7 MB gave 0.47 flags per MB; an older, held-out week of 10.7 MB gave 2.5 per MB. We count every flag as a false alarm because we did not look at any value; judged only by masked context, about 1.6 per MB in the held-out week had no secret context at all (public wallet addresses, URLs with query strings, hashes, paths), while the rest sat in secret-shaped code such as `KEY = "..."` or an `Authorization:` header and may be test fixtures or real secrets. The first replay is the one whose false alarms the v0.2 hard negatives were designed from, so it is optimistic; the held-out week was not used for any design decision. A live observe trial on our own agents produced almost no traffic and says nothing about false alarms. Version 0.1 as built raised 23.7 flags per MB on the same replay. About 16.7 of these came from a scoring bug: the tokenizer file carried padding settings, so in batched model calls short candidates were scored with pad tokens as input (fixed in 0.2; batched and single scores are now identical, with a regression test). The rest came from file paths, URL paths, slugs, hashes and words after "password", which version 0.2 addresses. Your own code and prompts may trigger other false alarms. Run observe mode first.
- **Known weak spots.** Identifiers that contain words like "secret", "token" or "key" (job names, branch names, skill names) were a blind spot of an earlier model and are the reason for extra training data: flagged on the identifier evaluation set (held out from training): 0.0 %. UUIDs and random slugs are ambiguous. Other languages and file types are untested.
- **Obfuscation.** Recall on split, line-wrapped, base64 and spaced secrets: 94.7 % / 93.4 % / 95.5 % / 77.4 %. Encodings outside the training set are missed.
- **Only what passes through the proxy.** An agent's own login, telemetry or update calls may bypass the base URL. Short strings (under 8 characters), tool definitions and opaque fields are skipped.
- **Not a data-loss-prevention system.** It looks for credentials, not personal data, source code or business documents.
- **Redact markers can end up in code** the agent writes (see Modes).
- **Speed.** The model costs about 46 ms per candidate on 4 CPU threads (server under load). On a laptop (Intel i9-13900H, 4 threads) a normal warm agent turn added 1.4 to 4.1 ms (p50) with the previous model version (version 0.2 has the same architecture and fewer candidates per turn; in the replay the median message scan fell from 53 ms to 9 ms on a server; not re-measured on a laptop); on a server 3 to 9 ms. A turn whose new text has candidates takes about 50 to 300 ms. The first sight of a large conversation took 0.2 to 9.7 s for 20 to 800 KB before background-history mode. Now, when the guard meets more than 60 KB of unseen text, it scans the system prompt and the last 4 messages before forwarding and checks older history in the background (that history already left in earlier turns); findings there are logged. `--cold-chars` and `--sync-tail` tune this.
- **Log growth.** Log and cache files rotate at 50 MB (one older `.1` file is kept).

## Security contact

Report vulnerabilities and bypasses to info@decisionmodels.io (see SECURITY.md). Please do not open a public issue for a bypass before we had a chance to look at it.

## Licence

MIT, © 2026 productivity-boost.com Betriebs UG (haftungsbeschränkt) & Co. KG (Decision Models). The decision model is fine-tuned from jhu-clsp/mmBERT-small (MIT); see the model card for the notice.
