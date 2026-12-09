"""Offline tests for the optional Redis atomic SET NX PX replay store adapter."""

from __future__ import annotations

import sys

import pytest

from mcp_hitl_guard import ReplayDetectedError, SignedConfirmationManager
from mcp_hitl_guard.contrib.redis_store import RedisReplayStore

SECRET = "super-secret-hmac-signing-key-32b!"


class FakeClock:
    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeRedis:
    """In-process stand-in implementing atomic SET NX PX semantics."""

    def __init__(self, clock: FakeClock) -> None:
        self._clock = clock
        self._entries: dict[str, tuple[str, float | None]] = {}
        self.set_calls: list[tuple[str, str, bool, int | None]] = []

    def _purge_expired(self) -> None:
        now = self._clock()
        expired = [k for k, (_, exp) in self._entries.items() if exp is not None and exp <= now]
        for key in expired:
            del self._entries[key]

    def set(
        self,
        name: str,
        value: str,
        *,
        nx: bool = False,
        px: int | None = None,
    ) -> bool | None:
        self.set_calls.append((name, value, nx, px))
        self._purge_expired()
        if nx and name in self._entries:
            return None
        expires_at = None if px is None else self._clock() + px / 1000.0
        self._entries[name] = (value, expires_at)
        return True


def test_import_does_not_pull_in_redis() -> None:
    assert "redis" not in sys.modules


def test_first_use_succeeds_and_replay_is_rejected() -> None:
    clock = FakeClock()
    store = RedisReplayStore(FakeRedis(clock), clock=clock)
    expires_at = clock() + 60.0

    assert store.mark_used("nonce-1", expires_at) is True
    assert store.mark_used("nonce-1", expires_at) is False
    assert store.mark_used("nonce-2", expires_at) is True


def test_keys_are_prefixed_and_ttl_matches_remaining_lifetime() -> None:
    clock = FakeClock()
    client = FakeRedis(clock)
    store = RedisReplayStore(client, key_prefix="tenant-a:nonce:", clock=clock)

    assert store.mark_used("n1", clock() + 12.5) is True
    key, value, nx, px = client.set_calls[-1]
    assert key == "tenant-a:nonce:n1"
    assert value == "1"
    assert nx is True
    assert px == 12_500


def test_nonce_becomes_reusable_after_token_expiry() -> None:
    clock = FakeClock()
    store = RedisReplayStore(FakeRedis(clock), clock=clock)

    assert store.mark_used("n1", clock() + 10.0) is True
    assert store.mark_used("n1", clock() + 10.0) is False

    clock.advance(10.0)
    assert store.mark_used("n1", clock() + 10.0) is True


def test_already_expired_nonce_still_uses_positive_ttl() -> None:
    clock = FakeClock()
    client = FakeRedis(clock)
    store = RedisReplayStore(client, clock=clock)

    assert store.mark_used("stale", clock() - 5.0) is True
    assert client.set_calls[-1][3] == 1


def test_empty_key_prefix_rejected() -> None:
    with pytest.raises(ValueError, match="key_prefix"):
        RedisReplayStore(FakeRedis(FakeClock()), key_prefix="")


def test_redis_store_integrates_with_signed_confirmation_manager() -> None:
    clock = FakeClock()
    manager = SignedConfirmationManager(
        SECRET,
        clock=clock,
        replay_store=RedisReplayStore(FakeRedis(clock), clock=clock),
    )
    challenge = manager.issue(
        tool_name="approve_po",
        arguments={"amount_usd": 450.0},
        workspace_id="ws_1",
        actor_id="user_9",
    )

    manager.verify_and_redeem(
        challenge.token,
        tool_name="approve_po",
        arguments={"amount_usd": 450.0},
        workspace_id="ws_1",
        actor_id="user_9",
    )
    with pytest.raises(ReplayDetectedError):
        manager.verify_and_redeem(
            challenge.token,
            tool_name="approve_po",
            arguments={"amount_usd": 450.0},
            workspace_id="ws_1",
            actor_id="user_9",
        )
