"""Focused tests for @guard_mcp_write workspace_param validation."""

from __future__ import annotations

import asyncio

import pytest

from mcp_hitl_guard.decorators import guard_mcp_write
from mcp_hitl_guard.scope import ScopeContext
from mcp_hitl_guard.tokens import SignedConfirmationManager


def _make_manager() -> SignedConfirmationManager:
    return SignedConfirmationManager(secret="unit-test-secret-key-0123456789")


def _ctx() -> ScopeContext:
    return ScopeContext(actor_id="alice", active_workspace_id="ws_main")


@pytest.mark.parametrize("bad_ws", [123, True, ["ws_other"], {"id": "ws_other"}])
def test_sync_guard_rejects_non_str_workspace_param(bad_ws: object) -> None:
    manager = _make_manager()
    called = False

    @guard_mcp_write(manager, context_getter=_ctx)
    def write_item(workspace_id: object = None, confirmation_token: str | None = None) -> str:
        nonlocal called
        called = True
        return f"ok:{workspace_id}"

    with pytest.raises(TypeError, match=f"workspace_id must be str \\| None, got {type(bad_ws).__name__}\\."):
        write_item(workspace_id=bad_ws)
    assert called is False

    challenge = write_item(workspace_id="ws_main")
    token = challenge["confirmation_token"]
    with pytest.raises(TypeError, match=f"workspace_id must be str \\| None, got {type(bad_ws).__name__}\\."):
        write_item(workspace_id=bad_ws, confirmation_token=token)
    assert called is False


@pytest.mark.parametrize("bad_ws", [123, True, ["ws_other"], {"id": "ws_other"}])
def test_async_guard_rejects_non_str_workspace_param(bad_ws: object) -> None:
    manager = _make_manager()
    called = False

    @guard_mcp_write(manager, context_getter=_ctx)
    async def write_item(workspace_id: object = None, confirmation_token: str | None = None) -> str:
        nonlocal called
        called = True
        return f"ok:{workspace_id}"

    async def _run() -> None:
        with pytest.raises(TypeError, match=f"workspace_id must be str \\| None, got {type(bad_ws).__name__}\\."):
            await write_item(workspace_id=bad_ws)

        challenge = await write_item(workspace_id="ws_main")
        token = challenge["confirmation_token"]
        with pytest.raises(TypeError, match=f"workspace_id must be str \\| None, got {type(bad_ws).__name__}\\."):
            await write_item(workspace_id=bad_ws, confirmation_token=token)

    asyncio.run(_run())
    assert called is False


def test_guard_preserves_valid_and_omitted_workspace_param() -> None:
    manager = _make_manager()

    @guard_mcp_write(manager, context_getter=_ctx, override_stale_memory=True)
    def write_item(workspace_id: str | None = None, confirmation_token: str | None = None) -> str:
        return f"ok:{workspace_id}"

    c1 = write_item()
    assert write_item(confirmation_token=c1["confirmation_token"]) == "ok:ws_main"

    c2 = write_item(workspace_id=None)
    assert write_item(workspace_id=None, confirmation_token=c2["confirmation_token"]) == "ok:ws_main"

    c3 = write_item(workspace_id="ws_main")
    assert write_item(workspace_id="ws_main", confirmation_token=c3["confirmation_token"]) == "ok:ws_main"
