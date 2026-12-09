"""Optional Redis-backed atomic single-use nonce store for multi-worker MCP servers."""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from typing import Protocol

DEFAULT_KEY_PREFIX = "mcp-hitl-guard:replay:"


class RedisSetClient(Protocol):
    """Minimal structural subset of ``redis.Redis`` required by ``RedisReplayStore``.

    ``redis.Redis`` satisfies this protocol, but so does any client exposing the atomic
    ``SET key value NX PX ttl`` command, which keeps this adapter free of a hard runtime
    dependency and trivially fakeable in offline tests.
    """

    def set(
        self,
        name: str,
        value: str,
        *,
        nx: bool = False,
        px: int | None = None,
    ) -> bool | str | bytes | None:
        """Atomically set ``name`` to ``value``; return None when ``nx`` and it exists.

        The union mirrors ``redis.Redis.set`` (older and newer redis-py releases), which
        can also return the previous value when called with ``get=True``; this adapter
        never requests that mode.
        """


class RedisReplayStore:
    """Atomic ``SET NX PX`` replay store sharing single-use nonces across MCP workers.

    A single ``SET key value NX PX ttl_ms`` command is atomic inside Redis, so concurrent
    ASGI workers cannot both redeem the same confirmation nonce. Keys expire automatically
    once the confirmation token's lifetime elapses, keeping Redis memory bounded.
    """

    def __init__(
        self,
        client: RedisSetClient,
        *,
        key_prefix: str = DEFAULT_KEY_PREFIX,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not key_prefix:
            raise ValueError("key_prefix must be non-empty.")
        self._client = client
        self._key_prefix = key_prefix
        self._clock = clock

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        """Record ``nonce`` until ``expires_at``; return False when already redeemed."""
        ttl_ms = max(1, math.ceil((expires_at - self._clock()) * 1000))
        stored = self._client.set(
            f"{self._key_prefix}{nonce}",
            "1",
            nx=True,
            px=ttl_ms,
        )
        return bool(stored)
