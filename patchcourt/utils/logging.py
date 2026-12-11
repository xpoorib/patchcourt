"""Structured logging with mandatory secret redaction.

No handler in PatchCourt may write an unredacted record.  The
:class:`RedactingFilter` rewrites every record's message before emission,
giving defence-in-depth if a caller forgets to redact.
"""

from __future__ import annotations

import json
import logging
import sys
from typing import Any

from patchcourt.utils.redaction import redact

_CONFIGURED = False


class RedactingFilter(logging.Filter):
    """Scrub secrets from log messages and arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = redact(message)
        if cleaned != message:
            record.msg = cleaned
            record.args = ()
        return True


class JsonFormatter(logging.Formatter):
    """Line-delimited JSON for machine consumption (CI, dashboard)."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        for key in ("finding_id", "agent", "file", "verdict", "duration_ms"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(*, verbose: bool = False, quiet: bool = False, json_logs: bool = False) -> None:
    """Configure the root ``patchcourt`` logger exactly once per process."""
    global _CONFIGURED
    logger = logging.getLogger("patchcourt")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    level = logging.DEBUG if verbose else logging.WARNING if quiet else logging.INFO
    if json_logs:
        handler: logging.Handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(JsonFormatter())
    else:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(levelname)-7s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced child logger (configured lazily)."""
    if not _CONFIGURED:
        configure_logging()
    return logging.getLogger(f"patchcourt.{name}")
