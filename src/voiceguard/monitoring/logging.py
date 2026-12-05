"""Structured JSON logging with automatic PII scrubbing and request correlation."""

from __future__ import annotations

import contextvars
import json
import logging
from datetime import datetime, timezone
from typing import Any

from voiceguard.safety.pii_detector import PiiDetector

request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")
_pii_scrubber = PiiDetector()


class PiiScrubbingJsonFormatter(logging.Formatter):
    """Formats logs as single-line JSON while stripping sensitive PII patterns."""

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        safe_message = _pii_scrubber.redact_text(raw_message)
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_ctx.get("-"),
            "msg": safe_message,
        }
        if record.exc_info:
            exc_text = self.formatException(record.exc_info)
            payload["exception"] = _pii_scrubber.redact_text(exc_text)
        extra_data = getattr(record, "extra_data", None)
        if isinstance(extra_data, dict):
            payload["data"] = {
                k: _pii_scrubber.redact_text(str(v)) if isinstance(v, str) else v
                for k, v in extra_data.items()
            }
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger("voiceguard")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(PiiScrubbingJsonFormatter())
        root.addHandler(handler)
    root.propagate = False


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"voiceguard.{name}")
