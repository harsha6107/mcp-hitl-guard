"""Optional contrib adapters for mcp-hitl-guard."""

from __future__ import annotations

from mcp_hitl_guard.contrib.asgi import ScopeContextMiddleware, current_scope_context
from mcp_hitl_guard.contrib.dynamodb import DynamoDBReplayStore, DynamoDBTable
from mcp_hitl_guard.contrib.redis_store import RedisReplayStore, RedisSetClient
from mcp_hitl_guard.contrib.sqlite_store import SQLiteReplayStore
from mcp_hitl_guard.contrib.xlsx_view import SafeXlsxView

__all__ = [
    "DynamoDBReplayStore",
    "DynamoDBTable",
    "RedisReplayStore",
    "RedisSetClient",
    "ScopeContextMiddleware",
    "SQLiteReplayStore",
    "SafeXlsxView",
    "current_scope_context",
]
