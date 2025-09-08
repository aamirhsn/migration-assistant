"""Structured JSON logging.

Every log line is a single JSON object so CloudWatch Logs Insights can query fields
directly (``fields server_id, event | filter level = "ERROR"``). Context such as the
request id or server id is attached with :func:`bind`.
"""

from __future__ import annotations

import contextvars
import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any

_context: contextvars.ContextVar[dict[str, Any]] = contextvars.ContextVar("log_context", default={})

_RESERVED = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}

# Field names that must never be written to logs even if passed by mistake.
_REDACT = {"password", "secret", "token", "authorization", "aws_secret_access_key", "credential"}


def _redact(value: Any, key: str = "") -> Any:
    if any(word in key.lower() for word in _REDACT):
        return "***redacted***"
    if isinstance(value, dict):
        return {k: _redact(v, k) for k, v in value.items()}
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        payload.update(_context.get())
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = _redact(value, key)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    if getattr(root, "_assurance_configured", False):
        root.setLevel(level)
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root.handlers = [handler]
    root.setLevel(level)
    for noisy in ("botocore", "boto3", "urllib3", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    root._assurance_configured = True  # type: ignore[attr-defined]


def bind(**fields: Any) -> contextvars.Token:
    return _context.set({**_context.get(), **fields})


def reset(token: contextvars.Token) -> None:
    _context.reset(token)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
