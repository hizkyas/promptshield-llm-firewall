"""Sliding-window rate limiter with Redis backend & thread-safe in-memory fallback."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, status

from app.core.config import get_settings


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _redis(self):
        url = get_settings().redis_url
        if not url:
            return None
        try:
            import redis  # type: ignore

            return redis.Redis.from_url(url, decode_responses=True)
        except Exception:
            return None

    def check(self, key: str, max_requests: int = 120, window_seconds: int = 60) -> None:
        r = self._redis()
        if r is not None:
            try:
                now_ms = int(time.time() * 1000)
                cutoff_ms = now_ms - window_seconds * 1000
                rkey = f"ps:rl:{key}"
                pipe = r.pipeline()
                pipe.zremrangebyscore(rkey, 0, cutoff_ms)
                pipe.zcard(rkey)
                pipe.zadd(rkey, {str(now_ms): now_ms})
                pipe.expire(rkey, window_seconds + 5)
                _, count, _, _ = pipe.execute()
                if int(count) >= max_requests:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limit exceeded for tenant.",
                    )
                return
            except HTTPException:
                raise
            except Exception:
                pass

        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded for tenant.",
                )
            q.append(now)


rate_limiter = RateLimiter()
