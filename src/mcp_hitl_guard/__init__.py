"""Stateless human-in-the-loop tokens, ReBAC scope guards, and safe tabular search for MCP."""

from mcp_hitl_guard.decorators import guard_mcp_write
from mcp_hitl_guard.jsonl import SafeJsonlView
from mcp_hitl_guard.scope import (
    AccessPolicy,
    AllOfPolicy,
    AnyOfPolicy,
    ScopeContext,
    ScopeSecurityError,
    StaticRolePolicy,
    UnauthorizedActionError,
    WorkspaceMismatchError,
    enforce_active_workspace,
)
from mcp_hitl_guard.tabular import SafeTabularView, TabularSearchResult, sanitize_cell
from mcp_hitl_guard.tokens import (
    ConfirmationChallenge,
    ConfirmationError,
    ExpiredTokenError,
    InMemoryReplayStore,
    InvalidSignatureError,
    PayloadMismatchError,
    ReplayDetectedError,
    ReplayStore,
    ReplayStoreFullError,
    SignedConfirmationManager,
    VerifiedConfirmation,
    canonical_args_digest,
)

__version__ = "0.3.2"

__all__ = [
    "AccessPolicy",
    "AllOfPolicy",
    "AnyOfPolicy",
    "ConfirmationChallenge",
    "ConfirmationError",
    "ExpiredTokenError",
    "InMemoryReplayStore",
    "InvalidSignatureError",
    "PayloadMismatchError",
    "ReplayDetectedError",
    "ReplayStore",
    "ReplayStoreFullError",
    "SafeTabularView",
    "SafeJsonlView",
    "ScopeContext",
    "ScopeSecurityError",
    "SignedConfirmationManager",
    "StaticRolePolicy",
    "TabularSearchResult",
    "UnauthorizedActionError",
    "VerifiedConfirmation",
    "WorkspaceMismatchError",
    "__version__",
    "canonical_args_digest",
    "enforce_active_workspace",
    "guard_mcp_write",
    "sanitize_cell",
]
