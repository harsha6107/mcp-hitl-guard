"""Optional synchronous psycopg 3 replay store with atomic nonce insertion."""

from __future__ import annotations

import importlib
import math
import threading
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from types import TracebackType
from typing import Any, Protocol, cast

_DELETE_EXPIRED = "DELETE FROM mcp_hitl_guard_replay WHERE expires_at <= %s"


class PostgresCursor(Protocol):
    @property
    def rowcount(self) -> int:
        """Number of rows affected by the last statement."""

    def execute(self, query: str, params: tuple[str | float, ...] | None = None) -> object:
        """Execute a parameterized statement."""

    def fetchone(self) -> tuple[Any, ...] | None:
        """Fetch the next result row, if any."""


class PostgresConnection(Protocol):
    autocommit: bool

    def transaction(self) -> AbstractContextManager[object]:
        """Commit on success and roll back on failure."""

    def cursor(self) -> AbstractContextManager[PostgresCursor]:
        """Open a cursor for this connection."""

    def close(self) -> None:
        """Close this dedicated connection."""


class PostgresReplayStore:
    """Record nonces in PostgreSQL until expiry, shared across cooperating workers.

    The store owns a dedicated idle autocommit connection. Do not use that connection
    elsewhere or wrap calls in an outer transaction: successful redemption must commit
    before the protected operation runs. Initialize schema once before starting workers.
    """

    def __init__(
        self,
        connection: PostgresConnection,
        *,
        clock: Callable[[], float] = time.time,
        initialize_schema: bool = True,
    ) -> None:
        if not connection.autocommit:
            raise ValueError("PostgresReplayStore requires a dedicated autocommit connection")
        self._connection = connection
        self._clock = clock
        self._lock = threading.Lock()
        self._closed = False
        if initialize_schema:
            with connection.transaction(), connection.cursor() as cursor:
                cursor.execute(
                    "CREATE TABLE IF NOT EXISTS mcp_hitl_guard_replay "
                    "(nonce TEXT PRIMARY KEY, expires_at DOUBLE PRECISION NOT NULL)"
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS mcp_hitl_guard_replay_expiry "
                    "ON mcp_hitl_guard_replay (expires_at)"
                )

    @classmethod
    def from_dsn(
        cls,
        dsn: str,
        *,
        clock: Callable[[], float] = time.time,
        initialize_schema: bool = True,
        **connect_kwargs: Any,
    ) -> PostgresReplayStore:
        """Connect lazily using the optional ``postgres`` extra and autocommit=True."""
        try:
            psycopg = importlib.import_module("psycopg")
        except ModuleNotFoundError as exc:
            raise ImportError(
                "PostgresReplayStore.from_dsn requires `pip install 'mcp-hitl-guard[postgres]'`."
            ) from exc
        connection = cast(
            PostgresConnection, psycopg.connect(dsn, autocommit=True, **connect_kwargs)
        )
        try:
            return cls(connection, clock=clock, initialize_schema=initialize_schema)
        except Exception:
            connection.close()
            raise

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("PostgresReplayStore is closed")

    def _cutoff(self, now: float | None) -> float:
        cutoff = self._clock() if now is None else now
        if isinstance(cutoff, bool) or not math.isfinite(cutoff):
            raise ValueError("now must be a finite number.")
        return cutoff

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        """Commit one fresh nonce, or return False for a duplicate; backend errors propagate."""
        with self._lock:
            self._ensure_open()
            # Both statements commit together; ON CONFLICT relies on the nonce primary key.
            with self._connection.transaction(), self._connection.cursor() as cursor:
                cursor.execute(_DELETE_EXPIRED, (self._clock(),))
                cursor.execute(
                    "INSERT INTO mcp_hitl_guard_replay (nonce, expires_at) VALUES (%s, %s) "
                    "ON CONFLICT (nonce) DO NOTHING",
                    (nonce, float(expires_at)),
                )
                inserted = cursor.rowcount == 1
            return inserted

    def prune_expired(self, *, now: float | None = None) -> int:
        """Delete nonces expiring at or before the cutoff and return the number removed."""
        with self._lock:
            self._ensure_open()
            cutoff = self._cutoff(now)
            with self._connection.transaction(), self._connection.cursor() as cursor:
                cursor.execute(_DELETE_EXPIRED, (cutoff,))
                return max(cursor.rowcount, 0)

    def active_count(self, *, now: float | None = None) -> int:
        """Count nonces expiring after the cutoff without deleting any rows."""
        with self._lock:
            self._ensure_open()
            cutoff = self._cutoff(now)
            with self._connection.transaction(), self._connection.cursor() as cursor:
                cursor.execute(
                    "SELECT COUNT(*) FROM mcp_hitl_guard_replay WHERE expires_at > %s",
                    (cutoff,),
                )
                row = cursor.fetchone()
                if row is None:
                    raise RuntimeError("PostgreSQL returned no row for COUNT(*)")
                return int(row[0])

    def close(self) -> None:
        """Close the owned connection; repeated close calls have no effect."""
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def __enter__(self) -> PostgresReplayStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
