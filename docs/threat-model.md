# Threat model and trust boundaries

These primitives protect specific boundaries inside an MCP server. They do not
make an arbitrary tool or client trustworthy. The server application must supply
authenticated identity, current workspace state, signing keys and access policy.
Treat tool arguments, conversation memory and attachment contents as untrusted.

## Argument changes after confirmation

`SignedConfirmationManager` signs a token binding the tool name, canonical argument
digest, workspace, actor, issue/expiry times and nonce. `verify_and_redeem` checks
the signature, expiry and binding against the current request. Changing the tool,
actor, workspace or canonical arguments invalidates that authorization.

`guard_mcp_write` binds arguments to the wrapped function's signature, applies its
defaults and excludes the confirmation-token parameter from the digest. Without a
token it returns a challenge instead of executing the function; with one it checks
and redeems the token before calling the function. Use stable, JSON-compatible
argument values: other objects are serialized using `str`, not an application-level
schema validator. Resource contents and business state are not part of the digest
unless the application explicitly includes their version or relevant values.

The signature proves that the server issued this token for these claims. It does
not prove that a human read or approved the summary. The application/client must
enforce its approval channel and decide who may obtain or redeem challenges. A
custom summary should faithfully describe the bound arguments.

## Replay and concurrent redemption

Redemption calls `ReplayStore.mark_used(nonce, expires_at)`. The store must atomically
accept a fresh nonce once and reject subsequent uses until token expiry.

- The default `InMemoryReplayStore` protects a single process with a lock. It loses
  state on restart and does not coordinate separate workers. When it holds
  `max_entries` unexpired nonces it refuses fresh redemptions
  (`ReplayStoreFullError`) instead of evicting one, so a redeemed token is never
  accepted twice; a full store blocks approvals until entries expire.
- `SQLiteReplayStore` persists nonces and uses a unique key to reject duplicates.
  Processes coordinating through it must use the same database.
- `RedisReplayStore` uses atomic `SET NX PX`; cooperating workers must share the
  Redis deployment and key namespace. Retention, availability and clock assumptions
  remain deployment responsibilities.

All verifiers accepting the same tokens need consistent replay state and trusted
clocks. Redemption happens **before** the tool runs: a tool failure still consumes
the token. This provides single-use authorization, not an exactly-once business
transaction, rollback or durable application-level idempotency.

## Cross-tenant workspace drift and permissions

`ScopeContext` is supplied by the host application, not authenticated by the
library. `enforce_active_workspace` normally rejects a requested workspace that
conflicts with the active workspace. With `override_stale_memory=True`, the active
workspace wins instead. The decorator uses that pinned workspace in the token's
argument and context binding.

Permission checks are opt-in through `required_permission`. Without a policy, that
permission must be in the context's scopes; with an `AccessPolicy`, its
`is_allowed` result controls access. `StaticRolePolicy` evaluates configured roles
and permissions, not a live identity provider or relationship database.

The host must refresh identity/workspace state on each request and enforce tenant
isolation in its data layer. The library cannot secure unguarded code paths,
incorrectly supplied context, or authorization decisions made by the application.

## Untrusted tabular attachments

`SafeTabularView` projects selected columns, retains a bounded number of rows and
sanitizes retained headers/cells. `sanitize_cell` strips control bytes, neutralizes
spreadsheet formula prefixes and caps displayed cell length. Search result limits
bound returned rows; `format_json` serializes that result and `format_markdown`
escapes table punctuation and normalizes line breaks.

Callers should explicitly select `allowed_columns` for their use case. Omitting it
retains every header; projection is not automatic sensitive-data classification.
Row/cell limits bound retained/displayed data, not the original attachment's byte
size or CSV-parser memory. The host must set upload, request and resource limits.

Sanitized text remains untrusted content. It is not a guarantee against all prompt
injection, executable code, misleading prose or later unsafe interpretation by an
LLM, spreadsheet or downstream renderer. Data returned by a search must not become
authority to bypass confirmation or access checks.

## Non-goals

- Authentication, login, OAuth/JWT validation, session management or a human approval UI.
- TLS, network isolation, transport security or rate limiting.
- Encryption or secret storage: tokens are signed, not encrypted, and claims are readable.
- Business validation, database transactions, tool sandboxing or side-effect rollback.
- Protection after signing keys, server code, supplied context or replay storage are compromised.

Keep signing keys private, treat tokens as sensitive authorization material, and
avoid logging either unnecessarily. This document describes current primitives;
it is not a claim that a deployment has been audited or is secure by construction.
