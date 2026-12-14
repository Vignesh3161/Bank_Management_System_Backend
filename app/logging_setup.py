"""Minimal structured logging setup (stdlib only).

JSON logs are enabled with LOG_FORMAT=json for production log collectors.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

from app.config import APP_ENV, APP_VERSION, LOG_FORMAT, LOG_LEVEL
from app.context import current_request_id


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "service": "digital-bank-of-india",
            "env": APP_ENV,
            "version": APP_VERSION,
            "request_id": current_request_id(),
        }
        for key in ("path", "method", "status_code", "duration_ms", "client_ip"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging() -> None:
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler()
    handler.setFormatter(
        JsonFormatter()
        if LOG_FORMAT == "json"
        else logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
    )
    root.addHandler(handler)
    root.setLevel(LOG_LEVEL)
    for noisy in ("uvicorn.access",):
        logging.getLogger(noisy).handlers.clear()
        logging.getLogger(noisy).propagate = True
