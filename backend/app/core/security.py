import re

_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|token|authorization|credential)\b\s*[:=]\s*([^\s,;]+)"
)
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
_OPENAI = re.compile(r"\bsk-[A-Za-z0-9_\-]{10,}\b")
_AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GITHUB = re.compile(r"\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def redact_text(value: str) -> str:
    """Replace credential-like text so it is not stored, logged, or sent to an AI provider."""
    if not value:
        return value
    redacted = _ASSIGNMENT.sub(lambda match: f"{match.group(1)}=[REDACTED]", value)
    redacted = _BEARER.sub("Bearer [REDACTED]", redacted)
    redacted = _OPENAI.sub("[REDACTED]", redacted)
    redacted = _AWS.sub("[REDACTED]", redacted)
    redacted = _GITHUB.sub("[REDACTED]", redacted)
    redacted = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", redacted)
    return redacted


def clamp_text(value: str, limit: int) -> str:
    cleaned = value.replace("\x00", "")
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."
