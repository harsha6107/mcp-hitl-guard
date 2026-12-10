# Casbin policy adapter

Install `mcp-hitl-guard[casbin]`, then load a model and policy:

```python
from mcp_hitl_guard.contrib.casbin_policy import CasbinPolicy

policy = CasbinPolicy.from_files("model.conf", "policy.csv")
```

Pass `policy` and `required_permission` to `guard_mcp_write` or
`enforce_active_workspace`. Each request calls
`enforce(context.actor_id, context.active_workspace_id, permission)`.
For example, use this domain-aware RBAC model:

```ini
[request_definition]
r = sub, dom, act
[policy_definition]
p = sub, dom, act
[role_definition]
g = _, _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.act == p.act
```

With the following policy, Alice may approve in workspace-a only:

```csv
p, approver, workspace-a, approve
g, alice, approver, workspace-a
```

Casbin manages these role assignments. `ScopeContext.roles` is not automatically
imported into the enforcer. The application must supply authenticated actor and
workspace context, a suitable model, and current policies.

For an existing synchronous enforcer, use `CasbinPolicy(enforcer)`; this path does
not import Casbin or require its extra. `from_files` lazily imports it. Decision
exceptions return `False`; model/policy construction errors propagate rather than
creating a usable policy. The adapter does not authenticate callers, refresh policy,
or provide an async enforcement interface.
