"""Optional, domain-aware Casbin AccessPolicy adapter."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Protocol, cast

from mcp_hitl_guard.scope import ScopeContext


class CasbinEnforcer(Protocol):
    """The synchronous decision interface required by CasbinPolicy."""

    def enforce(self, subject: str, domain: str, action: str) -> bool:
        """Decide whether subject may perform action in domain."""


class CasbinPolicy:
    """Delegate actor/workspace/permission decisions to a domain-aware enforcer.

    Casbin owns role assignments; ScopeContext.roles is not implicitly trusted or
    imported. Decision exceptions deny access. Configuration/loading errors propagate.
    """

    def __init__(self, enforcer: CasbinEnforcer) -> None:
        self._enforcer = enforcer

    @classmethod
    def from_files(cls, model_path: str | Path, policy_path: str | Path) -> CasbinPolicy:
        """Load a Casbin model and policy; import the optional extra only here."""
        try:
            casbin = importlib.import_module("casbin")
        except ModuleNotFoundError as exc:
            raise ImportError(
                "CasbinPolicy.from_files requires `pip install 'mcp-hitl-guard[casbin]'`."
            ) from exc
        enforcer = cast(CasbinEnforcer, casbin.Enforcer(str(model_path), str(policy_path)))
        return cls(enforcer)

    def is_allowed(self, context: ScopeContext, permission: str) -> bool:
        """Fail closed if the enforcer cannot evaluate this request."""
        try:
            return bool(
                self._enforcer.enforce(context.actor_id, context.active_workspace_id, permission)
            )
        except Exception:
            return False
