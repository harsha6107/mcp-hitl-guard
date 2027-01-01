# PostgreSQL replay storage

Install `mcp-hitl-guard[postgres]` for the optional psycopg 3 binary driver:

```python
from mcp_hitl_guard.contrib.postgres import PostgresReplayStore

store = PostgresReplayStore.from_dsn(dsn, connect_timeout=5)
# Pass store as SignedConfirmationManager(..., replay_store=store).
# Call store.close() at shutdown, or use it as a context manager.
```

No connection is opened when importing this module. `from_dsn` lazily imports
psycopg, creates a dedicated autocommit connection, and transfers ownership to the
store. It also accepts connection options such as `connect_timeout`; do not pass
`autocommit`, which is always enabled. Alternatively, pass an existing dedicated,
idle psycopg autocommit connection to `PostgresReplayStore(connection)`.

Initialize the fixed `mcp_hitl_guard_replay` table and expiry index once before
starting workers. The default initialization uses `CREATE ... IF NOT EXISTS` and
requires schema privileges. For a pre-provisioned schema, use
`initialize_schema=False` on each worker. Coordinate schema migrations separately;
do not run concurrent first-time schema initialization across workers.

Every `mark_used` call runs expiry cleanup and a parameterized
`INSERT ... ON CONFLICT (nonce) DO NOTHING` in one committed transaction. The nonce
primary key decides which cooperating worker succeeds. `True` means one row was
inserted; a duplicate returns `False`. Backend and commit errors propagate, so a
protected operation must not proceed when storage fails.

All cooperating workers must use the same database/schema and trusted clocks.
Keep the connection exclusive to the store: do not reuse it for application SQL
or call the store within an outer transaction. Redemption must commit before the
tool executes; a nested savepoint is not sufficient. The store serializes calls
within its process, while PostgreSQL supplies cross-connection uniqueness.

Cleanup runs automatically during redemption. During idle periods, call
`store.prune_expired()` to delete rows that expire at or before the current
time and return the number removed. For monitoring, `store.active_count()`
counts rows that expire strictly after the current time without deleting any.

Both methods use the store's clock unless you pass a finite timestamp with
`now=`. Never pass an untrusted future timestamp to `prune_expired`. It can
remove records for tokens that are still valid, allowing them to be used again.

This adapter does not schedule vacuuming, manage backups, configure database
permissions/TLS, or make tool side effects transactional. Its unit tests use
mock connections. Check live PostgreSQL integration in the deployment environment.
