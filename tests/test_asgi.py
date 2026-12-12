"""Tests for the framework-independent ASGI scope context middleware."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import pytest

from mcp_hitl_guard.contrib.asgi import (
    ASGIMessage,
    ASGIReceive,
    ASGIScope,
    ASGISend,
    ScopeContextMiddleware,
    current_scope_context,
)
from mcp_hitl_guard.scope import ScopeContext


async def empty_receive() -> ASGIMessage:
    return {"type": "http.request", "body": b"", "more_body": False}


async def empty_send(message: ASGIMessage) -> None:
    return None


def make_context(actor_id: str) -> ScopeContext:
    return ScopeContext(actor_id=actor_id, active_workspace_id=f"workspace-{actor_id}")


async def call_app(
    app: Callable[[ASGIScope, ASGIReceive, ASGISend], Awaitable[None]], scope: ASGIScope
) -> None:
    await app(scope, empty_receive, empty_send)


def test_current_scope_context_requires_request_context() -> None:
    with pytest.raises(RuntimeError, match="No ScopeContext is available"):
        current_scope_context()


async def test_middleware_exposes_scope_context_during_request() -> None:
    expected = make_context("alice")
    seen: list[ScopeContext] = []

    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        seen.append(current_scope_context())

    middleware = ScopeContextMiddleware(app, lambda scope: expected)
    await call_app(middleware, {"type": "http", "path": "/"})

    assert seen == [expected]
    with pytest.raises(RuntimeError, match="No ScopeContext is available"):
        current_scope_context()


async def test_middleware_resets_context_when_app_raises() -> None:
    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        assert current_scope_context() == make_context("alice")
        raise LookupError("app failed")

    middleware = ScopeContextMiddleware(app, lambda scope: make_context("alice"))
    with pytest.raises(LookupError, match="app failed"):
        await call_app(middleware, {"type": "http"})

    with pytest.raises(RuntimeError, match="No ScopeContext is available"):
        current_scope_context()


async def test_middleware_isolates_concurrent_requests() -> None:
    both_started = asyncio.Event()
    started = 0
    seen: dict[str, str] = {}

    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        nonlocal started
        context = current_scope_context()
        actor_id = str(scope["actor_id"])
        started += 1
        if started == 2:
            both_started.set()
        await both_started.wait()
        seen[actor_id] = context.actor_id

    middleware = ScopeContextMiddleware(app, lambda scope: make_context(str(scope["actor_id"])))
    await asyncio.gather(
        call_app(middleware, {"type": "http", "actor_id": "alice"}),
        call_app(middleware, {"type": "http", "actor_id": "bob"}),
    )

    assert seen == {"alice": "alice", "bob": "bob"}


async def test_none_context_is_available_as_no_context_and_is_reset() -> None:
    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        with pytest.raises(RuntimeError, match="No ScopeContext is available"):
            current_scope_context()

    middleware = ScopeContextMiddleware(app, lambda scope: None)
    await call_app(middleware, {"type": "http"})
    with pytest.raises(RuntimeError, match="No ScopeContext is available"):
        current_scope_context()


async def test_lifespan_scope_skips_context_factory_and_runs_app() -> None:
    called = False
    app_called = False

    def context_factory(scope: ASGIScope) -> ScopeContext:
        nonlocal called
        called = True
        return make_context("alice")

    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        nonlocal app_called
        app_called = True

    middleware = ScopeContextMiddleware(app, context_factory)
    await call_app(middleware, {"type": "lifespan"})

    assert called is False
    assert app_called is True
