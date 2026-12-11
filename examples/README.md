# Purchase-order MCP server

With Python 3.11+ and a checkout, run the example with the official Python MCP SDK:

```sh
uv run --with 'mcp>=2.3,<3' python examples/purchase_order_server.py
```

It serves MCP over **stdio**; waiting silently for client messages is normal. Connect
an MCP client using the command above, with this checkout as its working directory.
The example was checked with the official `mcp` SDK 2.3.0 (Python 3.11+). The core
package still requires no MCP runtime dependency. Do not print application messages
to stdout, which belongs to the protocol.

1. Call `search_catalog` with `{"query": "bearing", "workspace_id": "ws_demo"}`.
   Only `sku` and `description` are returned; the internal-note column is excluded.
2. Call `submit_purchase_order` with
   `{"vendor_id": "V-DEMO", "amount_usd": 12.5, "workspace_id": "ws_demo"}`.
   The result is `confirmation_required`, containing a summary, expiry and
   `confirmation_token`. No order is added yet.
3. Present the summary to the human through your client's approval UI. After approval,
   call the same tool with **unchanged arguments** plus the returned token in
   `confirmation_token`. The result is `submitted` with a synthetic `demo-...` ID.
   A second redemption of the same token is rejected.

The guard binds the token to the actor, active workspace, tool and canonical
arguments. A conflicting workspace is rejected rather than taken from conversation
memory. The fixed demo identity has the buyer role; it is not authentication. The
application/client must enforce human approval: a signed token alone does not prove
that somebody read the summary or clicked approve.

All catalog data and orders are synthetic and stored in memory; no real purchase,
payment or external service is used. A new random signing key is generated on each
start, so restarting invalidates outstanding challenges and clears demo orders and
replay state. Before adapting this for a deployment, replace the fixed session with
trusted request identity/workspace state, configure persistent/shared replay storage
as appropriate, and add application validation and authentication.
