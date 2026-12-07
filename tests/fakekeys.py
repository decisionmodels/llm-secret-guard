"""Fake credentials built at runtime in real formats, so no key-shaped literal sits in the repository."""
import secrets

ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _rand(alphabet, n):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def aws_key():
    return "AKIA" + _rand(B32, 16)


def github_token():
    return "ghp_" + _rand(ALNUM, 36)


def tool_result_body(secret, marker=""):
    """An Anthropic-style request whose last tool result contains the secret."""
    text = f"{marker} {secret}\nDEBUG=1\n" if marker else f"AWS_ACCESS_KEY_ID={secret}\nDEBUG=1\n"
    return {"model": "x", "system": "You are a coding agent.", "messages": [
        {"role": "user", "content": "deploy it"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "cat .env"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": text}]}]}


def clean_body():
    return {"model": "x", "messages": [{"role": "user", "content": "Refactor utils.py please, keep max_tokens=4096."}]}
