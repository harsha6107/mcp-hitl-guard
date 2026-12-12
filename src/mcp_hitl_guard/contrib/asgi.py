"""ASGI middleware for exposing request scope context through a context variable."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar, Token
from typing import Any

from mcp_hitl_guard.scope import ScopeContext

ASGIScope = Mapping[str, Any]
ASGIMessage = dict[str, Any]
ASGIReceive = Callable[[], Awaitable[ASGIMessage]]
ASGISend = Callable[[ASGIMessage], Awaitable[None]]
ASGIApp = Callable[[ASGIScope, ASGIReceive, ASGISend], Awaitable[None]]
ScopeContextGetter = Callable[[ASGIScope], ScopeContext | None]

_current_context: ContextVar[ScopeContext | None] = ContextVar(
    "mcp_hitl_guard_scope_context", default=None
)


def current_scope_context() -> ScopeContext:
    """Return the context set for the current request.

    Raises:
        RuntimeError: If called outside middleware or if the request has no context.
    """
    context = _current_context.get()
    if context is None:
        raise RuntimeError(
            "No ScopeContext is available; call this within a request handled by "
            "ScopeContextMiddleware and provide a context from its scope getter."
        )
    return context


class ScopeContextMiddleware:
    """Set a caller-derived ``ScopeContext`` while an ASGI request is handled.

    The getter owns authentication and may return ``None`` when no context applies.
    """

    def __init__(self, app: ASGIApp, context_factory: ScopeContextGetter) -> None:
        self._app = app
        self.context_factory = context_factory

    async def __call__(self, scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self._app(scope, receive, send)
            return

        context = self.context_factory(scope)
        token: Token[ScopeContext | None] = _current_context.set(context)
        try:
            await self._app(scope, receive, send)
        finally:
            _current_context.reset(token)
