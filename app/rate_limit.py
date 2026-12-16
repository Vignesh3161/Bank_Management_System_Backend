"""Request rate limiting.

Default is in-process memory (single node). Production can use Redis for
shared state across replicas via RATE_LIMIT_BACKEND=redis.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from app.config import RATE_LIMIT_BACKEND, REDIS_URL

_RATE_BUCKETS: dict[tuple[str, str], deque[float]] = defaultdict(deque)
_RATE_LOCK = threading.Lock()
_REDIS_CLIENT = None
_REDIS_LOCK = threading.Lock()


def _get_redis():
    global _REDIS_CLIENT
    if _REDIS_CLIENT is not None:
        return _REDIS_CLIENT
    with _REDIS_LOCK:
        if _REDIS_CLIENT is not None:
            return _REDIS_CLIENT
        if RATE_LIMIT_BACKEND != "redis" or not REDIS_URL:
            return None
        try:
            import redis  # type: ignore

            _REDIS_CLIENT = redis.Redis.from_url(REDIS_URL, decode_responses=True)
            _REDIS_CLIENT.ping()
        except Exception:
            _REDIS_CLIENT = None
        return _REDIS_CLIENT


def check_rate_limit(*, ip: str, bucket: str, limit: int, window_seconds: int) -> tuple[bool, int]:
    """Return (allowed, remaining_seconds_hint)."""
    now = time.monotonic()
    client = _get_redis()
    if client is not None:
        key = f"dbi:rl:{bucket}:{ip}:{int(time.time() // window_seconds)}"
        try:
            count = client.incr(key)
            if count == 1:
                client.expire(key, window_seconds + 2)
            if count > limit:
                return False, window_seconds
            return True, 0
        except Exception:
            # fall back to local limiter if Redis is unavailable
            pass

    with _RATE_LOCK:
        entries = _RATE_BUCKETS[(ip, bucket)]
        cutoff = now - window_seconds
        while entries and entries[0] <= cutoff:
            entries.popleft()
        if len(entries) >= limit:
            retry_after = max(1, int(window_seconds - (now - entries[0])))
            return False, retry_after
        entries.append(now)
        return True, 0
