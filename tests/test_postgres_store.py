from __future__ import annotations

import importlib
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_hitl_guard import (
    ExpiredTokenError,
    PayloadMismatchError,
    ReplayDetectedError,
    SignedConfirmationManager,
)
from mcp_hitl_guard.contrib.postgres import PostgresReplayStore


class Database:
    def __init__(self) -> None:
        self.rows: dict[str, float] = {}
        self.lock = threading.Lock()


class Cursor:
    def __init__(self, connection: Connection) -> None:
        self.connection = connection
        self.rowcount = 0
        self.result: tuple[int] | None = None

    def fetchone(self) -> tuple[int] | None:
        return self.result

    def execute(self, query: str, params: tuple[str | float, ...] | None = None) -> object:
        assert self.connection.in_transaction
        self.connection.calls.append((query, params))
        if query.startswith("CREATE"):
            return None
        assert params is not None
        rows = self.connection.database.rows
        if query == "SELECT COUNT(*) FROM mcp_hitl_guard_replay WHERE expires_at > %s":
            self.result = (sum(expiry > float(params[0]) for expiry in rows.values()),)
        elif query == "DELETE FROM mcp_hitl_guard_replay WHERE expires_at <= %s":
            expired = [key for key, expiry in rows.items() if expiry <= float(params[0])]
            for key in expired:
                del rows[key]
            self.rowcount = len(expired)
        elif query.startswith("INSERT"):
            if self.connection.fail_insert:
                raise OSError("backend unavailable")
            assert "ON CONFLICT (nonce) DO NOTHING" in query
            nonce = str(params[0])
            self.rowcount = int(nonce not in rows)
            if self.rowcount:
                rows[nonce] = float(params[1])
        else:
            raise AssertionError("Unexpected statement")
        return None


class Connection:
    def __init__(self, database: Database | None = None) -> None:
        self.database = database if database is not None else Database()
        self.autocommit = True
        self.in_transaction = False
        self.closed = False
        self.commits = 0
        self.rollbacks = 0
        self.fail_insert = False
        self.calls: list[tuple[str, tuple[str | float, ...] | None]] = []

    @contextmanager
    def transaction(self) -> Iterator[object]:
        with self.database.lock:
            before = dict(self.database.rows)
            self.in_transaction = True
            try:
                yield None
            except Exception:
                self.database.rows.clear()
                self.database.rows.update(before)
                self.rollbacks += 1
                raise
            else:
                self.commits += 1
            finally:
                self.in_transaction = False

    @contextmanager
    def cursor(self) -> Iterator[Cursor]:
        yield Cursor(self)

    def close(self) -> None:
        self.closed = True


def test_atomic_insert_uses_parameters_and_rejects_duplicates() -> None:
    connection = Connection()
    store = PostgresReplayStore(connection, clock=lambda: 1000.0)
    assert store.mark_used("example'nonce", 1100.0)
    assert not store.mark_used("example'nonce", 1100.0)
    insert, params = connection.calls[-1]
    assert "example'nonce" not in insert
    assert params == ("example'nonce", 1100.0)
    assert connection.commits == 3  # schema, accepted insert, duplicate attempt


def test_expired_rows_are_cleaned_before_new_insert() -> None:
    connection = Connection()
    now = [1000.0]
    store = PostgresReplayStore(connection, clock=lambda: now[0], initialize_schema=False)
    assert connection.calls == []
    assert store.mark_used("nonce", 1001.0)
    assert not store.mark_used("nonce", 1001.0)
    now[0] = 1001.0
    assert store.mark_used("nonce", 1010.0)
    assert connection.database.rows == {"nonce": 1010.0}


def test_maintenance_counts_without_deleting_and_prunes_through_cutoff() -> None:
    connection = Connection()
    store = PostgresReplayStore(connection, clock=lambda: 100.0, initialize_schema=False)
    assert store.active_count() == 0
    assert store.mark_used("early", 110.0)
    assert store.mark_used("boundary", 120.0)
    assert store.mark_used("live", 130.0)

    assert store.active_count(now=120.0) == 1
    assert store.active_count() == 3
    assert store.prune_expired() == 0
    assert store.prune_expired(now=120.0) == 2
    assert store.prune_expired(now=120.0) == 0
    assert connection.database.rows == {"live": 130.0}
    assert not store.mark_used("live", 130.0)


@pytest.mark.parametrize("now", [False, True, float("nan"), float("inf"), float("-inf")])
def test_invalid_maintenance_cutoff_never_reaches_database(now: float) -> None:
    connection = Connection()
    store = PostgresReplayStore(connection, clock=lambda: now, initialize_schema=False)
    with pytest.raises(ValueError):
        store.active_count(now=now)
    with pytest.raises(ValueError):
        store.prune_expired(now=now)
    with pytest.raises(ValueError):
        store.active_count()
    with pytest.raises(ValueError):
        store.prune_expired()
    assert connection.calls == []


def test_backend_failure_rolls_back_and_propagates() -> None:
    connection = Connection()
    connection.database.rows["old"] = 900.0
    connection.fail_insert = True
    store = PostgresReplayStore(connection, clock=lambda: 1000.0, initialize_schema=False)
    with pytest.raises(OSError, match="backend unavailable"):
        store.mark_used("new", 1100.0)
    assert connection.database.rows == {"old": 900.0}
    assert connection.rollbacks == 1 and connection.commits == 0


def test_shared_store_rejects_cross_worker_confirmation_replay() -> None:
    database = Database()
    stores = [
        PostgresReplayStore(Connection(database), clock=lambda: 1000.0, initialize_schema=False)
        for _ in range(2)
    ]
    managers = [
        SignedConfirmationManager(
            "public-test-only-postgres-replay-key", replay_store=store, clock=lambda: 1000.0
        )
        for store in stores
    ]
    kwargs: dict[str, Any] = {
        "tool_name": "example",
        "arguments": {"record": 1},
        "workspace_id": "workspace",
        "actor_id": "actor",
    }
    challenge = managers[0].issue(**kwargs)
    managers[1].verify_and_redeem(challenge.token, **kwargs)
    with pytest.raises(ReplayDetectedError):
        managers[0].verify_and_redeem(challenge.token, **kwargs)


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("expired", ExpiredTokenError),
        ("arguments", PayloadMismatchError),
        ("workspace", PayloadMismatchError),
        ("actor", PayloadMismatchError),
    ],
)
def test_invalid_confirmations_never_touch_store(case: str, expected: type[Exception]) -> None:
    connection = Connection()
    now = [1000.0]
    store = PostgresReplayStore(connection, clock=lambda: now[0], initialize_schema=False)
    manager = SignedConfirmationManager(
        "public-test-only-postgres-replay-key", replay_store=store, clock=lambda: now[0]
    )
    kwargs: dict[str, Any] = {
        "tool_name": "example",
        "arguments": {"record": 1},
        "workspace_id": "workspace",
        "actor_id": "actor",
    }
    challenge = manager.issue(**kwargs)
    if case == "expired":
        now[0] = challenge.expires_at
    elif case == "arguments":
        kwargs["arguments"] = {"record": 2}
    elif case == "workspace":
        kwargs["workspace_id"] = "other"
    else:
        kwargs["actor_id"] = "other"
    with pytest.raises(expected):
        manager.verify_and_redeem(challenge.token, **kwargs)
    assert connection.calls == []


def test_requires_autocommit_and_closes_owned_connection() -> None:
    connection = Connection()
    connection.autocommit = False
    with pytest.raises(ValueError, match="autocommit"):
        PostgresReplayStore(connection)
    connection.autocommit = True
    with PostgresReplayStore(connection, initialize_schema=False) as store:
        assert store.mark_used("nonce", 9_999_999_999.0)
    assert connection.closed
    store.close()
    with pytest.raises(RuntimeError, match="closed"):
        store.mark_used("nonce", 1100.0)
    with pytest.raises(RuntimeError, match="PostgresReplayStore is closed"):
        store.active_count()
    with pytest.raises(RuntimeError, match="PostgresReplayStore is closed"):
        store.prune_expired()


def test_optional_import_and_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = Connection()
    captured: dict[str, Any] = {}

    def connect(dsn: str, **kwargs: Any) -> Connection:
        captured.update(dsn=dsn, **kwargs)
        return connection

    monkeypatch.setattr(importlib, "import_module", lambda name: SimpleNamespace(connect=connect))
    store = PostgresReplayStore.from_dsn(
        "postgresql://demo.invalid/example", connect_timeout=2, initialize_schema=False
    )
    assert captured == {
        "dsn": "postgresql://demo.invalid/example",
        "autocommit": True,
        "connect_timeout": 2,
    }
    store.close()
    assert connection.closed


def test_missing_driver_has_extra_guidance(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> Any:
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(importlib, "import_module", missing)
    with pytest.raises(ImportError, match=r"mcp-hitl-guard\[postgres\]"):
        PostgresReplayStore.from_dsn("postgresql://demo.invalid/example")
