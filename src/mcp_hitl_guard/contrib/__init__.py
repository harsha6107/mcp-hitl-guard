"""Optional contrib adapters for mcp-hitl-guard."""

from __future__ import annotations

from mcp_hitl_guard.contrib.asgi import ScopeContextMiddleware, current_scope_context
from mcp_hitl_guard.contrib.redis_store import RedisReplayStore, RedisSetClient
from mcp_hitl_guard.contrib.sqlite_store import SQLiteReplayStore

__all__ = [
    "RedisReplayStore",
    "RedisSetClient",
    "ScopeContextMiddleware",
    "SQLiteReplayStore",
    "current_scope_context",
]
