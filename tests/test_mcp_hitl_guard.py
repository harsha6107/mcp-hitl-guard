"""Comprehensive security, concurrency, ReBAC scope, and tabular sanitization tests."""

from __future__ import annotations

import math
import time
from typing import Any

import pytest

from mcp_hitl_guard import (
    ConfirmationChallenge,
    ExpiredTokenError,
    InMemoryReplayStore,
    InvalidSignatureError,
    PayloadMismatchError,
    ReplayDetectedError,
    ReplayStoreFullError,
    SafeTabularView,
    ScopeContext,
    SignedConfirmationManager,
    StaticRolePolicy,
    UnauthorizedActionError,
    WorkspaceMismatchError,
    canonical_args_digest,
    enforce_active_workspace,
    guard_mcp_write,
    sanitize_cell,
)

SECRET = "super-secret-hmac-signing-key-32b!"


class FakeClock:
    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_canonical_args_digest_order_independent() -> None:
    d1 = canonical_args_digest({"b": 2, "a": [1, {"y": "z", "x": True}]})
    d2 = canonical_args_digest({"a": [1, {"x": True, "y": "z"}], "b": 2})
    assert d1 == d2
    assert d1 != canonical_args_digest({"b": 3, "a": [1, {"x": True, "y": "z"}]})


def test_issue_verify_and_single_use_replay_protection() -> None:
    clock = FakeClock()
    mgr = SignedConfirmationManager(SECRET, ttl_seconds=300.0, clock=clock)
    args = {"order_id": "PO-104", "amount_usd": 450.0}

    challenge = mgr.issue(
        tool_name="approve_po",
        arguments=args,
        workspace_id="ws_1",
        actor_id="user_9",
    )
    assert challenge.token.startswith("hitl1.")

    verified = mgr.verify_and_redeem(
        challenge.token,
        tool_name="approve_po",
        arguments={"amount_usd": 450.0, "order_id": "PO-104"},
        workspace_id="ws_1",
        actor_id="user_9",
    )
    assert verified.tool_name == "approve_po"
    assert verified.nonce == challenge.nonce

    # Second redemption with the exact same token must raise ReplayDetectedError
    with pytest.raises(ReplayDetectedError):
        mgr.verify_and_redeem(
            challenge.token,
            tool_name="approve_po",
            arguments=args,
            workspace_id="ws_1",
            actor_id="user_9",
        )


def test_token_expiration_and_secret_rotation() -> None:
    clock = FakeClock()
    old_mgr = SignedConfirmationManager("old-signing-secret-at-least-16-bytes", clock=clock)
    rotated_mgr = SignedConfirmationManager(
        "new-signing-secret-at-least-16-bytes",
        fallback_secrets=("old-signing-secret-at-least-16-bytes",),
        clock=clock,
    )

    ch = old_mgr.issue(
        tool_name="delete_item",
        arguments={"item_id": "SKU-7"},
        workspace_id="ws_acme",
        actor_id="alice",
        ttl_seconds=60.0,
    )
    # Verified cleanly through fallback secret during key rotation
    rotated_mgr.verify_and_redeem(
        ch.token,
        tool_name="delete_item",
        arguments={"item_id": "SKU-7"},
        workspace_id="ws_acme",
        actor_id="alice",
    )

    ch_exp = rotated_mgr.issue(
        tool_name="delete_item",
        arguments={"item_id": "SKU-8"},
        workspace_id="ws_acme",
        actor_id="alice",
        ttl_seconds=60.0,
    )
    clock.advance(60.0)
    with pytest.raises(ExpiredTokenError):
        rotated_mgr.verify_and_redeem(
            ch_exp.token,
            tool_name="delete_item",
            arguments={"item_id": "SKU-8"},
            workspace_id="ws_acme",
            actor_id="alice",
        )


def test_tampered_arguments_context_and_signature_rejected() -> None:
    mgr = SignedConfirmationManager(SECRET)
    ch = mgr.issue(
        tool_name="transfer_budget",
        arguments={"amount": 50},
        workspace_id="ws_a",
        actor_id="buyer_1",
    )

    # Bait-and-switch argument escalation ($50 -> $50,000)
    with pytest.raises(PayloadMismatchError, match="arguments were modified"):
        mgr.verify_and_redeem(
            ch.token,
            tool_name="transfer_budget",
            arguments={"amount": 50_000},
            workspace_id="ws_a",
            actor_id="buyer_1",
        )

    # Cross-workspace replay attempt
    with pytest.raises(PayloadMismatchError, match="workspace"):
        mgr.verify_and_redeem(
            ch.token,
            tool_name="transfer_budget",
            arguments={"amount": 50},
            workspace_id="ws_b",
            actor_id="buyer_1",
        )

    # Cross-actor replay attempt
    with pytest.raises(PayloadMismatchError, match="actor"):
        mgr.verify_and_redeem(
            ch.token,
            tool_name="transfer_budget",
            arguments={"amount": 50},
            workspace_id="ws_a",
            actor_id="buyer_2",
        )

    # Forged signature
    bad_tok = ch.token[:-4] + "AAAA"
    with pytest.raises(InvalidSignatureError):
        mgr.verify_and_redeem(
            bad_tok,
            tool_name="transfer_budget",
            arguments={"amount": 50},
            workspace_id="ws_a",
            actor_id="buyer_1",
        )


def test_replay_store_full_refuses_instead_of_evicting() -> None:
    clock = FakeClock()
    store = InMemoryReplayStore(max_entries=2, clock=clock)
    assert store.mark_used("n1", clock() + 10.0) is True
    assert store.mark_used("n2", clock() + 20.0) is True
    # Full of unexpired nonces: a fresh nonce is refused, nothing evicted.
    with pytest.raises(ReplayStoreFullError):
        store.mark_used("n3", clock() + 30.0)
    # The refused nonce was not recorded, and existing nonces still
    # report as replays while the store is full.
    assert store.mark_used("n1", clock() + 10.0) is False
    assert store.mark_used("n2", clock() + 20.0) is False
    # Capacity frees as entries expire.
    clock.advance(11.0)
    assert store.mark_used("n3", clock() + 30.0) is True


def test_workspace_scope_pinning_and_rebac_policy() -> None:
    policy = StaticRolePolicy(
        {
            "viewer": {"orders:read"},
            "buyer": {"orders:read", "orders:write"},
        }
    )
    ctx = ScopeContext(
        actor_id="u_1",
        active_workspace_id="ws_active",
        roles=frozenset({"viewer"}),
    )

    with pytest.raises(WorkspaceMismatchError):
        enforce_active_workspace(ctx, requested_workspace_id="ws_stale_from_chat")

    # Active workspace outranks stale chat memory when override_stale_memory=True
    pinned = enforce_active_workspace(
        ctx,
        requested_workspace_id="ws_stale_from_chat",
        override_stale_memory=True,
        required_permission="orders:read",
        policy=policy,
    )
    assert pinned == "ws_active"

    with pytest.raises(UnauthorizedActionError):
        enforce_active_workspace(
            ctx,
            required_permission="orders:write",
            policy=policy,
        )


async def test_guard_mcp_write_async_and_sync_decorators() -> None:
    clock = FakeClock()
    mgr = SignedConfirmationManager(SECRET, clock=clock)
    policy = StaticRolePolicy({"buyer": {"po:submit"}})
    executed_calls: list[tuple[str, float, str]] = []

    def get_ctx() -> ScopeContext:
        return ScopeContext(
            actor_id="harsha",
            active_workspace_id="ws_26m",
            roles=frozenset({"buyer"}),
        )

    @guard_mcp_write(
        mgr,
        context_getter=get_ctx,
        required_permission="po:submit",
        policy=policy,
        override_stale_memory=True,
    )
    async def submit_po(
        part_number: str,
        qty: float,
        workspace_id: str = "ws_26m",
        confirmation_token: str | None = None,
    ) -> dict[str, object]:
        executed_calls.append((part_number, qty, workspace_id))
        return {"status": "ok", "part_number": part_number, "workspace_id": workspace_id}

    # 1. Initial call without token does NOT execute side effect and overrides stale workspace_id
    challenge = await submit_po("6204-2RS/C3", 10.0, workspace_id="ws_old_chat")
    assert challenge["status"] == "confirmation_required"
    assert challenge["workspace_id"] == "ws_26m"
    assert executed_calls == []

    tok = str(challenge["confirmation_token"])

    # 2. Tampering qty with issued token fails
    with pytest.raises(PayloadMismatchError):
        await submit_po("6204-2RS/C3", 999.0, confirmation_token=tok)
    assert executed_calls == []

    # 3. Presenting valid token executes tool once with pinned active workspace
    res = await submit_po("6204-2RS/C3", 10.0, workspace_id="ws_old_chat", confirmation_token=tok)
    assert res == {"status": "ok", "part_number": "6204-2RS/C3", "workspace_id": "ws_26m"}
    assert executed_calls == [("6204-2RS/C3", 10.0, "ws_26m")]


def test_guard_mcp_write_sync_tool() -> None:
    mgr = SignedConfirmationManager(SECRET)
    ctx = ScopeContext(
        actor_id="admin_1",
        active_workspace_id="ws_core",
        scopes=frozenset({"catalog:delete"}),
    )

    @guard_mcp_write(mgr, context_getter=lambda: ctx, required_permission="catalog:delete")
    def delete_sku(sku: str, confirmation_token: str | None = None) -> str:
        return f"deleted:{sku}"

    ch = delete_sku("SKU-900")
    assert isinstance(ch, dict)
    assert ch["status"] == "confirmation_required"
    out = delete_sku("SKU-900", confirmation_token=ch["confirmation_token"])
    assert out == "deleted:SKU-900"


def test_safe_tabular_view_neutralizes_formulas_and_projects_columns() -> None:
    csv_payload = (
        "sku,description,internal_secret,formula_attack\n"
        "6204-2RS/C3,Deep groove ball bearing,TOP_SECRET_TOKEN,=CMD|' /C calc'!A0\n"
        "6205-ZZ,Shielded bearing,HIDDEN_2,@SUM(1+1)\n"
    )
    view = SafeTabularView(
        csv_payload,
        allowed_columns=("sku", "description", "formula_attack"),
        max_cell_chars=40,
    )
    assert view.columns == ("sku", "description", "formula_attack")
    res = view.search("6204-2RS ball", limit=5)
    assert len(res.rows) == 1
    row = res.rows[0]
    assert "internal_secret" not in row
    assert row["formula_attack"].startswith("'=CMD")
    assert sanitize_cell("+1-2\x00bad") == "'+1-2bad"


def test_verify_and_redeem_rejects_non_ascii_token_segments() -> None:
    mgr = SignedConfirmationManager(SECRET)
    ch = mgr.issue(
        tool_name="delete_sku",
        arguments={"sku": "SKU-900"},
        workspace_id="ws_core",
        actor_id="admin_1",
    )
    prefix, payload, sig = ch.token.split(".")

    for bad_token in (f"{prefix}.{payload}.é", f"{prefix}.é.{sig}"):
        with pytest.raises(InvalidSignatureError):
            mgr.verify_and_redeem(
                bad_token,
                tool_name="delete_sku",
                arguments={"sku": "SKU-900"},
                workspace_id="ws_core",
                actor_id="admin_1",
            )


def test_confirmation_challenge_expires_in_active_boundary_and_expired(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = FakeClock(1_700_000_000.0)
    mgr = SignedConfirmationManager(SECRET, ttl_seconds=300.0, clock=clock)
    ch = mgr.issue(
        tool_name="approve_po",
        arguments={"order_id": "PO-104", "amount_usd": 450.0},
        workspace_id="ws_1",
        actor_id="user_9",
    )

    # Active window (float, sub-second, and int timestamps)
    rem_start = ch.expires_in(now=1_700_000_000.0)
    assert type(rem_start) is float
    assert rem_start == 300.0
    assert ch.expires_in(now=1_700_000_120.5) == pytest.approx(179.5)
    assert ch.expires_in(now=1_700_000_299.75) == pytest.approx(0.25)
    rem_int = ch.expires_in(now=1_700_000_100)
    assert type(rem_int) is float
    assert rem_int == 200.0

    # Exact expiry boundary clamps to +0.0 and aligns with verify_and_redeem expiry
    clock.advance(300.0)
    rem_boundary = ch.expires_in(now=clock())
    assert rem_boundary == 0.0
    assert math.copysign(1.0, rem_boundary) == 1.0
    with pytest.raises(ExpiredTokenError):
        mgr.verify_and_redeem(
            ch.token,
            tool_name="approve_po",
            arguments={"order_id": "PO-104", "amount_usd": 450.0},
            workspace_id="ws_1",
            actor_id="user_9",
        )

    # Past expiry stays clamped at 0.0
    assert ch.expires_in(now=ch.expires_at + 45.0) == 0.0
    assert ch.expires_in(now=ch.expires_at + 1_000_000.0) == 0.0

    # The default clock is deterministic in this test too.
    monkeypatch.setattr(time, "time", lambda: ch.expires_at - 0.25)
    assert ch.expires_in() == pytest.approx(0.25)
    monkeypatch.setattr(time, "time", lambda: ch.expires_at + 10.0)
    assert ch.expires_in() == 0.0


@pytest.mark.parametrize("bad_now", [math.nan, math.inf, -math.inf])
def test_confirmation_challenge_expires_in_rejects_non_finite_now(bad_now: float) -> None:
    clock = FakeClock()
    mgr = SignedConfirmationManager(SECRET, ttl_seconds=60.0, clock=clock)
    ch = mgr.issue(
        tool_name="approve_po",
        arguments={"order_id": "PO-104"},
        workspace_id="ws_1",
        actor_id="user_9",
    )
    with pytest.raises(ValueError, match="finite"):
        ch.expires_in(now=bad_now)
    with pytest.raises(ValueError, match="finite"):
        ch.format_prompt_summary(now=bad_now)


def test_confirmation_challenge_expires_in_rejects_bool_and_non_finite_expires_at() -> None:
    clock = FakeClock()
    mgr = SignedConfirmationManager(SECRET, ttl_seconds=60.0, clock=clock)
    ch = mgr.issue(
        tool_name="approve_po",
        arguments={"order_id": "PO-104"},
        workspace_id="ws_1",
        actor_id="user_9",
    )
    bad_bool: Any = True
    with pytest.raises(ValueError, match="finite"):
        ch.expires_in(now=bad_bool)

    bad_ch = ConfirmationChallenge(
        token="hitl1.a.b",
        tool_name="approve_po",
        workspace_id="ws_1",
        actor_id="user_9",
        args_sha256="0" * 64,
        issued_at=1_700_000_000.0,
        expires_at=math.inf,
        nonce="nonce-bad",
    )
    with pytest.raises(ValueError, match="finite"):
        bad_ch.expires_in(now=1_700_000_000.0)


def test_confirmation_challenge_format_prompt_summary_safe_and_stable() -> None:
    clock = FakeClock(1_700_000_000.0)
    mgr = SignedConfirmationManager(SECRET, ttl_seconds=300.0, clock=clock)
    ch = mgr.issue(
        tool_name="approve_po",
        arguments={"order_id": "PO-SECRET-999", "notes": "PRIVATE_ARGUMENT_TEXT"},
        workspace_id="ws_1",
        actor_id="user_9",
    )

    active = ch.format_prompt_summary(now=1_700_000_000.0)
    assert active == "Confirm approve_po in workspace ws_1 as user_9 (expires in 300s)"
    assert active == ch.format_prompt_summary(now=1_700_000_000.0)

    # Sub-second positive remainder rounds up to 1s instead of displaying 0s while active
    sub_sec = ch.format_prompt_summary(now=1_700_000_299.75)
    assert sub_sec == "Confirm approve_po in workspace ws_1 as user_9 (expires in 1s)"

    # Exact boundary and past expiry render expired
    assert (
        ch.format_prompt_summary(now=ch.expires_at)
        == "Confirm approve_po in workspace ws_1 as user_9 (expired)"
    )
    assert (
        ch.format_prompt_summary(now=ch.expires_at + 10.0)
        == "Confirm approve_po in workspace ws_1 as user_9 (expired)"
    )

    # Must never leak token, nonce, digest, or raw arguments
    for secret in (
        ch.token,
        ch.nonce,
        ch.args_sha256,
        "hitl1.",
        "PO-SECRET-999",
        "PRIVATE_ARGUMENT_TEXT",
    ):
        assert secret not in active

    # Untrusted control bytes, newlines, ANSI escapes, and oversized labels are neutralized
    dirty_ch = ConfirmationChallenge(
        token="hitl1.secret.sig",
        tool_name="delete_\x1b[31mitem\nFAKE: ok",
        workspace_id="ws_\x00prod\t" + ("x" * 100),
        actor_id="actor\r\nadmin",
        args_sha256="a" * 64,
        issued_at=1_700_000_000.0,
        expires_at=1_700_000_060.0,
        nonce="private-nonce-123",
    )
    cleaned = dirty_ch.format_prompt_summary(now=1_700_000_000.0)
    assert "\n" not in cleaned
    assert "\r" not in cleaned
    assert "\x1b" not in cleaned
    assert "\x00" not in cleaned
    assert "hitl1." not in cleaned
    assert "private-nonce-123" not in cleaned
    assert "a" * 64 not in cleaned
    assert "..." in cleaned
    assert len(cleaned) <= 260


def test_confirmation_representations_hide_signed_token() -> None:
    mgr = SignedConfirmationManager(SECRET, clock=FakeClock())
    challenge = mgr.issue(
        tool_name="approve_order",
        arguments={"order": 17},
        workspace_id="workspace-test",
        actor_id="reviewer",
    )
    signature = challenge.token.rsplit(".", 1)[-1]
    verified = mgr.verify_and_redeem(
        challenge.token,
        tool_name="approve_order",
        arguments={"order": 17},
        workspace_id="workspace-test",
        actor_id="reviewer",
    )
    for approval in (challenge, verified):
        for rendered in (repr(approval), str(approval)):
            assert challenge.token not in rendered
            assert signature not in rendered
            assert "approve_order" in rendered
            assert "workspace-test" in rendered
            assert f"expires_at={challenge.expires_at!r}" in rendered

    response = challenge.to_mcp_response(summary="Confirm order")
    assert response["confirmation_token"] == challenge.token


def test_prompt_summary_strips_unicode_format_characters() -> None:
    challenge = ConfirmationChallenge(
        token="unused",
        tool_name="approve\u202eorder\u200b",
        workspace_id="订\u2066单\u2069",
        actor_id="\u200d\ufeff",
        args_sha256="a" * 64,
        issued_at=100.0,
        expires_at=160.0,
        nonce="unused",
    )

    assert challenge.format_prompt_summary(now=100.0) == (
        "Confirm approveorder in workspace 订单 as unknown (expires in 60s)"
    )
