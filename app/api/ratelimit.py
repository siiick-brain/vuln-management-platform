"""Token buckets per API key and per client IP.

shortcut: buckets live in process memory, so N instances allow N times the limit and a
restart refills every bucket; move them to a shared store (Redis or a PostgreSQL table)
before running more than one instance.
"""

import math
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import Settings
from app.errors import AppError, error_response

# Bounds memory under IP or key spraying. Evicting the least recently used bucket only
# ever refills that bucket, so an attacker cannot use eviction to throttle someone else.
MAX_BUCKETS = 50_000


class TokenBucket:
    def __init__(self, per_minute: int, burst: int) -> None:
        self.rate = per_minute / 60.0
        self.burst = float(burst)
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def take(self, key: str) -> None:
        """Spend one token or raise 429 with the seconds until one is available."""
        now = time.monotonic()
        with self._lock:
            tokens, at = self._buckets.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - at) * self.rate)
            allowed = tokens >= 1
            self._buckets[key] = (tokens - 1 if allowed else tokens, now)
            if len(self._buckets) > MAX_BUCKETS:
                self._buckets.popitem(last=False)
        if not allowed:
            wait = math.ceil((1 - tokens) / self.rate)
            raise AppError(
                429,
                "rate_limited",
                "too many requests",
                retryable=True,
                headers={"Retry-After": str(max(wait, 1))},
            )


@dataclass(frozen=True)
class Limiters:
    by_key: TokenBucket
    by_ip: TokenBucket

    @classmethod
    def from_settings(cls, s: Settings) -> "Limiters":
        return cls(
            TokenBucket(s.rate_limit_per_minute, s.rate_limit_burst),
            TokenBucket(s.anon_rate_limit_per_minute, s.anon_rate_limit_burst),
        )


def client_ip(scope: Scope) -> str:
    # The socket peer only. X-Forwarded-For is client controlled unless a trusted proxy
    # rewrites it, and no proxy is configured, so honouring it would let anyone pick a bucket.
    client = scope.get("client")
    return client[0] if client else "unknown"


class AnonymousRateLimit:
    """Charges the client IP for requests that carry no API key.

    Requests with a key are charged by the auth dependency once the key is checked:
    the key bucket when it is valid, the IP bucket when it is not.
    """

    def __init__(self, app: ASGIApp, limiters: Limiters) -> None:
        self.app = app
        self.limiters = limiters

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not any(k == b"x-api-key" for k, _ in scope["headers"]):
            try:
                self.limiters.by_ip.take(client_ip(scope))
            except AppError as exc:
                await error_response(exc)(scope, receive, send)
                return
        await self.app(scope, receive, send)
