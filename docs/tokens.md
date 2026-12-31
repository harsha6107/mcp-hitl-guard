# Signed confirmation tokens

Use `SignedConfirmationManager` to bind a pending write to the tool, authenticated
actor, active workspace and arguments. Issue a short-lived challenge, show the
actual request to the human approver, and redeem the token only after approval.

## Issue, approve and redeem

The example runs entirely in memory. It simulates the approval step; a real
application must authenticate the actor and obtain approval through a trusted
channel before calling the redemption code.

```python
import secrets

from mcp_hitl_guard import (
    InMemoryReplayStore,
    PayloadMismatchError,
    ReplayDetectedError,
    SignedConfirmationManager,
)

manager = SignedConfirmationManager(
    secret=secrets.token_bytes(32),
    ttl_seconds=60,
    replay_store=InMemoryReplayStore(),
)
request = {
    "tool_name": "create_order",
    "arguments": {"vendor_id": "V-9", "quantity": 2},
    "workspace_id": "demo-workspace",
    "actor_id": "demo-actor",
}
challenge = manager.issue(**request)
assert challenge.expires_at > challenge.issued_at

# Simulate an incorrect resubmission: it must not consume the valid token.
try:
    manager.verify_and_redeem(
        challenge.token, **{**request, "arguments": {"vendor_id": "V-9", "quantity": 3}}
    )
except PayloadMismatchError:
    pass
else:
    raise AssertionError("Modified arguments accepted")

# In production, run this only after obtaining trusted human approval.
verified = manager.verify_and_redeem(challenge.token, **request)
assert verified.args_sha256 == challenge.args_sha256

# A second redemption of the same valid request is rejected.
try:
    manager.verify_and_redeem(challenge.token, **request)
except ReplayDetectedError:
    print("Replay rejected")
else:
    raise AssertionError("Token was reused")
```

The token is signed, not encrypted. Do not log it or the signing secret. Use a
secret manager and a consistent signing key across the services that issue and
verify a token. The claims include the canonical JSON argument digest rather than
the arguments themselves. Use JSON-compatible arguments and include relevant
resource versions if approval depends on mutable application state. A matching
digest is not a substitute for business validation.

## Token lifetime and replay state

The default TTL is 300 seconds; supply `ttl_seconds` to the manager or override it
on `issue()`. Valid TTLs are greater than zero and at most 3600 seconds. Expired
tokens are rejected at or after the expiry time. The same manager and replay store
should be used throughout the in-memory demonstration.

For deployed systems, the replay store must atomically remember every redeemed
nonce until expiry and be shared by all verifiers. The bounded in-memory store is
for local, single-process use, not durable distributed replay prevention. Consult
the [threat model](threat-model.md) and [PostgreSQL replay store](postgres.md)
guide for deployment considerations. A successful redemption consumes the token
before executing the write; it does not make the business transaction exactly once.

`InMemoryReplayStore` holds at most `max_entries` nonces (10,000 by default). When it
is full of unexpired nonces, it refuses new redemptions with `ReplayStoreFullError`
until entries expire. Set `max_entries` above the number of redemptions you expect
within your longest token TTL, or use a shared Redis or PostgreSQL store on busy
servers.

Use `store.active_count()` to check how many slots are in use without changing
the store. During idle periods, `store.prune_expired()` frees expired slots and
returns the number removed. Both use the store clock by default. Only pass
`now=` from a trusted clock, since pruning with a future timestamp can discard
replay protection for tokens that are still valid.

## Inspect a token from the command line

`mcp-hitl-guard inspect` decodes a token and checks its signature and expiry without
redeeming it. The signing secret is read from an environment variable and never
printed. Pass `-` to read the token from standard input, which keeps it out of your
shell history.

```bash
mcp-hitl-guard inspect - --secret-env HITL_SECRET < token.txt
```

| Option | Purpose |
| --- | --- |
| `--secret-env VAR` | Environment variable holding the signing secret (required). |
| `--fallback-secret-env VAR` | Also accept a previous secret after rotation. Repeatable. |
| `--args-json JSON` | Check that these tool arguments match the token's argument digest. |
| `--json` | Print the result as JSON. |

The exit code is `0` for a valid token, `1` for a token that is malformed, expired,
wrongly signed or does not match `--args-json`, and `2` for a missing secret or invalid
options. A valid result does not show whether the token was already redeemed, because
`inspect` does not consult the replay store.

## Verification errors

All five exceptions derive from `ConfirmationError`.

| Exception | Cause |
| --- | --- |
| `InvalidSignatureError` | Malformed token, invalid HMAC, unsupported version or invalid required claims. |
| `ExpiredTokenError` | The verification clock has reached or passed the expiry time. |
| `PayloadMismatchError` | The current tool, workspace, actor or canonical argument digest differs from the token. |
| `ReplayDetectedError` | The replay store reports that this nonce was already redeemed. |
| `ReplayStoreFullError` | `InMemoryReplayStore` holds `max_entries` unexpired nonces and refuses a fresh redemption rather than evicting one; retry after entries expire, raise `max_entries`, or use a shared store. |

Reject the write on verification failure. If the request changes or the token
expires, show the new request and obtain fresh approval. Never automatically run
a write without a verified token. For wrapped MCP tools, see the
[`guard_mcp_write` quickstart](../README.md#1-protect-mutating-mcp-tools-guard_mcp_write).
