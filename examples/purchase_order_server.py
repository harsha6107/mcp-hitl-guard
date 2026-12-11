"""Python 3.11+ demo: uv run --with 'mcp>=2.3,<3' python examples/purchase_order_server.py."""

from __future__ import annotations

import math
import secrets
from typing import Any

from mcp.server import MCPServer

from mcp_hitl_guard import (
    SafeTabularView,
    ScopeContext,
    SignedConfirmationManager,
    StaticRolePolicy,
    enforce_active_workspace,
    guard_mcp_write,
)

mcp = MCPServer("Purchase order confirmation demo")
manager = SignedConfirmationManager(secrets.token_hex(32))
policy = StaticRolePolicy({"buyer": {"orders:read", "orders:create"}})
catalog = SafeTabularView(
    "sku,description,internal_note\nB-42,6204 bearing,not projected\nN-10,M10 nut,not projected\n",
    allowed_columns=("sku", "description"),
    max_rows_scanned=100,
    max_cell_chars=80,
)
orders: list[dict[str, object]] = []


def current_context() -> ScopeContext:
    """Fixed synthetic session; replace with authenticated request state in an application."""
    return ScopeContext("demo-user", "ws_demo", roles=frozenset({"buyer"}))


@mcp.tool()
def search_catalog(query: str, workspace_id: str = "ws_demo") -> dict[str, object]:
    """Search the projected synthetic catalog in the active workspace."""
    enforce_active_workspace(
        current_context(),
        requested_workspace_id=workspace_id,
        required_permission="orders:read",
        policy=policy,
    )
    result = catalog.search(query, limit=5)
    return {"columns": list(result.columns), "rows": list(result.rows)}


@mcp.tool()
@guard_mcp_write(
    manager,
    context_getter=current_context,
    required_permission="orders:create",
    policy=policy,
)
def submit_purchase_order(
    vendor_id: str,
    amount_usd: float,
    workspace_id: str = "ws_demo",
    confirmation_token: str | None = None,
) -> dict[str, Any]:
    """Confirm a synthetic order; no purchasing service or real payment is called."""
    if not vendor_id.strip() or not math.isfinite(amount_usd) or amount_usd <= 0:
        raise ValueError("Provide a vendor and a positive finite amount")
    order: dict[str, object] = {
        "status": "submitted",
        "order_id": f"demo-{len(orders) + 1}",
        "vendor_id": vendor_id,
        "amount_usd": amount_usd,
        "workspace_id": workspace_id,
    }
    orders.append(order)
    return order


if __name__ == "__main__":
    mcp.run(transport="stdio")
