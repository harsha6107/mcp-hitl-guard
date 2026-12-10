from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import pytest

from mcp_hitl_guard import (
    AccessPolicy,
    ScopeContext,
    UnauthorizedActionError,
    enforce_active_workspace,
)
from mcp_hitl_guard.contrib.casbin_policy import CasbinPolicy


@pytest.mark.parametrize("allowed", [True, False])
def test_delegates_actor_workspace_and_permission(allowed: bool) -> None:
    calls: list[tuple[str, str, str]] = []

    class Enforcer:
        def enforce(self, subject: str, domain: str, action: str) -> bool:
            calls.append((subject, domain, action))
            return allowed

    policy: AccessPolicy = CasbinPolicy(Enforcer())
    context = ScopeContext("user", "workspace", roles=frozenset({"admin"}))
    assert policy.is_allowed(context, "approve") is allowed
    assert calls == [("user", "workspace", "approve")]


@pytest.mark.parametrize(
    "error", [ValueError("invalid"), RuntimeError("failed"), OSError("offline")]
)
def test_enforcer_errors_deny_access(error: Exception) -> None:
    class BrokenEnforcer:
        def enforce(self, subject: str, domain: str, action: str) -> bool:
            raise error

    policy = CasbinPolicy(BrokenEnforcer())
    context = ScopeContext("user", "workspace")
    assert not policy.is_allowed(context, "approve")
    with pytest.raises(UnauthorizedActionError):
        enforce_active_workspace(context, required_permission="approve", policy=policy)


def test_optional_dependency_error_is_actionable(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> Any:
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(importlib, "import_module", missing)
    with pytest.raises(ImportError, match=r"mcp-hitl-guard\[casbin\]"):
        CasbinPolicy.from_files("model.conf", "policy.csv")


def test_real_domain_rbac_model(tmp_path: Path) -> None:
    pytest.importorskip("casbin")
    model = tmp_path / "model.conf"
    model.write_text(
        "[request_definition]\nr = sub, dom, act\n"
        "[policy_definition]\np = sub, dom, act\n"
        "[role_definition]\ng = _, _, _\n"
        "[policy_effect]\ne = some(where (p.eft == allow))\n"
        "[matchers]\nm = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.act == p.act\n",
        encoding="utf-8",
    )
    rules = tmp_path / "policy.csv"
    rules.write_text(
        "p, approver, workspace-a, approve\ng, alice, approver, workspace-a\n", encoding="utf-8"
    )
    policy = CasbinPolicy.from_files(model, rules)
    assert policy.is_allowed(ScopeContext("alice", "workspace-a"), "approve")
    assert not policy.is_allowed(ScopeContext("alice", "workspace-b"), "approve")
    assert not policy.is_allowed(ScopeContext("bob", "workspace-a"), "approve")
    assert not policy.is_allowed(ScopeContext("alice", "workspace-a"), "delete")
