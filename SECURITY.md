# Security policy

Secret Guard (`llm-secret-guard`) is a local tool that keeps secrets out of coding-agent LLM requests. We take reports about bypasses, false negatives on common secret formats, and anything that could make the guard leak data seriously.

**Report privately to info@decisionmodels.io** with a description and, if possible, a reproduction that uses fake secrets only. Please never send us a real credential. We answer within a few working days and credit reporters who want it.

Supported version: the latest release.

Scope reminders (see README, Limits): the guard protects against accidents, not against a determined exfiltrator; secrets encoded in ways it does not recognise can pass; it only sees traffic that goes through its base URL.
