"""Simple outbox worker (demo/ops).

Run: python -m app.worker_outbox
Production: replace with a real worker + provider integrations and retries/DLQ.
"""

from __future__ import annotations

import time

from app.config import APP_ENV
from app.db import SessionLocal
from app.logging_setup import configure_logging
from app.services.outbox import process_outbox_once


def main() -> None:
    configure_logging()
    poll_seconds = float(__import__("os").getenv("OUTBOX_POLL_SECONDS", "5"))
    batch = int(__import__("os").getenv("OUTBOX_BATCH_SIZE", "50"))
    print(f"outbox worker starting (env={APP_ENV}, poll={poll_seconds}s, batch={batch})")
    while True:
        with SessionLocal() as db:
            count = process_outbox_once(db, limit=batch)
            if count:
                print(f"processed {count} outbox event(s)")
        time.sleep(poll_seconds)


if __name__ == "__main__":
    main()
