"""
Core security utilities and secret redaction engine for Thread Trace.

Provides centralized in-memory credential redaction, log sanitization,
evidence bounding, and unmasked secret verification across the backend
and scanner worker pipelines.
"""

import re
from typing import ClassVar


class RedactionEngine:
    """Centralized regex-based secret redaction engine."""

    # AWS Access Key ID
    RE_AWS_KEY: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(AKIA[0-9A-Z]{16})\b"
    )

    # GitHub Personal Access Tokens (classic and fine-grained)
    RE_GITHUB_PAT: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(gh[pousr]_[0-9a-zA-Z]{36}|github_pat_[A-Za-z0-9_]{20,})\b"
    )

    # Private Cryptographic Keys (multiline block)
    RE_PRIVATE_KEY: ClassVar[re.Pattern[str]] = re.compile(
        r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----"
    )

    # Slack Webhook URLs
    RE_SLACK_WEBHOOK: ClassVar[re.Pattern[str]] = re.compile(
        r"https://hooks\.slack\.com/services/[A-Za-z0-9+/_-]+"
    )

    # Slack Tokens
    RE_SLACK_TOKEN: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(xox[baprs]-[0-9a-zA-Z\-]{10,})\b"
    )

    # Stripe Live API Keys
    RE_STRIPE_KEY: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(sk_live_[0-9a-zA-Z]{24,})\b"
    )

    # OpenAI-style API Keys (sk-... excluding sk_live_)
    RE_OPENAI_KEY: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(sk-(?!live_)[A-Za-z0-9_\-]{10,})\b"
    )

    # Bearer Tokens
    RE_BEARER_TOKEN: ClassVar[re.Pattern[str]] = re.compile(
        r"(Bearer\s+)[a-zA-Z0-9_\-\.]{20,}",
        flags=re.IGNORECASE,
    )

    # Database Connection Strings with Passwords
    RE_DB_CONN: ClassVar[re.Pattern[str]] = re.compile(
        r"""((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:]+:)([^@\s'"]+)(@[a-zA-Z0-9_\-\.]+)""",
        flags=re.IGNORECASE,
    )

    @classmethod
    def redact(cls, text: str) -> str:
        """
        Redact all detected sensitive tokens, keys, and credentials from text.

        Args:
            text: Input string (e.g. source snippet, log message, error trace).

        Returns:
            str: Masked string safe for storage, logging, and external transmission.
        """
        if not text:
            return ""

        redacted = text

        # 1. Private keys
        redacted = cls.RE_PRIVATE_KEY.sub("[REDACTED_PRIVATE_KEY]", redacted)

        # 2. Database connection strings (mask password)
        redacted = cls.RE_DB_CONN.sub(r"\g<1>********\g<3>", redacted)

        # 3. AWS Access Keys
        redacted = cls.RE_AWS_KEY.sub("AKIA****************", redacted)

        # 4. GitHub Tokens
        redacted = cls.RE_GITHUB_PAT.sub("[REDACTED_GITHUB_TOKEN]", redacted)

        # 5. Slack Webhooks & Tokens
        redacted = cls.RE_SLACK_WEBHOOK.sub("https://hooks.slack.com/services/[REDACTED]", redacted)
        redacted = cls.RE_SLACK_TOKEN.sub("[REDACTED_SLACK_TOKEN]", redacted)

        # 6. Stripe Keys
        redacted = cls.RE_STRIPE_KEY.sub("[REDACTED_STRIPE_KEY]", redacted)

        # 7. OpenAI-style Keys
        redacted = cls.RE_OPENAI_KEY.sub("[REDACTED]", redacted)

        # 8. Bearer Tokens
        redacted = cls.RE_BEARER_TOKEN.sub(r"\1[REDACTED_BEARER_TOKEN]", redacted)

        return redacted

    @classmethod
    def contains_unmasked_secret(cls, text: str) -> bool:
        """
        Check whether text contains any identifiable unmasked credentials.

        Returns:
            bool: True if an unmasked secret is found, False otherwise.
        """
        if not text:
            return False

        if cls.RE_AWS_KEY.search(text):
            return True
        if cls.RE_GITHUB_PAT.search(text):
            return True
        if cls.RE_PRIVATE_KEY.search(text):
            return True
        if cls.RE_STRIPE_KEY.search(text):
            return True
        if cls.RE_SLACK_TOKEN.search(text):
            return True
        if cls.RE_OPENAI_KEY.search(text):
            return True

        return False


_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|token|authorization|credential)\b\s*[:=]\s*([^\s,;]+)"
)
_BEARER_SHORT = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
_PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def _replace_assignment(match: re.Match[str], full_text: str) -> str:
    value = match.group(2)
    stripped = value.strip("\"'")
    if (
        "[REDACTED" in value
        or "AKIA****************" in value
        or stripped == "********"
    ):
        return match.group(0)
    if (
        match.group(1).lower() == "authorization"
        and stripped.lower() == "bearer"
        and full_text[match.end() :].lstrip().startswith("[REDACTED")
    ):
        return match.group(0)
    return f"{match.group(1)}=[REDACTED]"


def redact_text(value: str) -> str:
    """Replace credential-like text so it is not stored, logged, or sent to an AI provider."""
    if not value:
        return value
    redacted = RedactionEngine.redact(value)
    redacted = _BEARER_SHORT.sub("Bearer [REDACTED]", redacted)
    redacted = _PRIVATE_KEY_HEADER.sub("[REDACTED PRIVATE KEY]", redacted)
    redacted = _ASSIGNMENT.sub(lambda match: _replace_assignment(match, redacted), redacted)
    return redacted


def clamp_text(value: str, limit: int) -> str:
    """Strip null bytes and bound text length to limit characters with trailing ellipsis."""
    if limit <= 0:
        return ""
    cleaned = value.replace("\x00", "")
    if len(cleaned) <= limit:
        return cleaned
    if limit <= 3:
        return cleaned[:limit]
    return cleaned[: limit - 3] + "..."


def redact_secrets(text: str) -> str:
    """Convenience helper to redact secrets from any string."""
    return RedactionEngine.redact(text)


def contains_unmasked_secret(text: str) -> bool:
    """Convenience helper to check for unmasked secrets."""
    return RedactionEngine.contains_unmasked_secret(text)


def sanitize_log(msg: str) -> str:
    """Sanitize log messages before writing to log handlers."""
    return RedactionEngine.redact(msg)


def bound_evidence(evidence: str, max_chars: int = 1000) -> str:
    """Bound evidence string length to max_chars with trailing ellipsis."""
    if not evidence:
        return ""
    return clamp_text(evidence, max_chars)
