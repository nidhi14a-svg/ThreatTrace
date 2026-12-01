import logging

from app.core.config import settings
from app.core.security import redact_text


class RedactingFilter(logging.Filter):
    """Drop credential-like values from log records before they are emitted."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.args:
                record.msg = record.msg % record.args
                record.args = ()
            record.msg = redact_text(str(record.msg))
        except Exception:
            record.msg = "Log record redaction failed"
            record.args = ()
        return True


def configure_logging() -> None:
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        root.addHandler(handler)
    for handler in root.handlers:
        if not any(isinstance(existing, RedactingFilter) for existing in handler.filters):
            handler.addFilter(RedactingFilter())
