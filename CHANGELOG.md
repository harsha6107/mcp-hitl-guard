# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- `InMemoryReplayStore` now refuses a fresh redemption with the new exported
  `ReplayStoreFullError` when it holds `max_entries` unexpired nonces, instead of
  evicting the nonce closest to expiry (which let that token be redeemed twice).
  Expired nonces are still pruned first, and a replay while full still returns
  `False` (#85).

## [0.3.2] - 2026-12-20

### Added
- `mcp-hitl-guard --version` CLI flag reporting the installed package version with a source-checkout fallback (#61, #67, @exitliqllm).
- Comprehensive `mcp-hitl-guard inspect` CLI regression suite covering malformed payloads, empty/unknown args, and `--help` output (#60, #68, @Ganeshredd).
- Query-free Markdown record previews (`view.format_markdown(limit=...)`) on `SafeJsonlView` and `SafeTabularView` (#62, #69, @exitliqllm).
- `SQLiteReplayStore.prune_expired()` and `SQLiteReplayStore.active_count()` maintenance helpers (#52, #70, @AnkitPandit120).

## [0.3.1] - 2026-12-18

### Added
- `AllOfPolicy` and `AnyOfPolicy` — fail-closed, short-circuiting `AccessPolicy` composition (#51, #54, @Pybsama).

## [0.3.0] - 2026-12-18

### Added
- `SafeTabularView` delimiter validation and `from_tsv()` helper (#34, @amirplop).
- Deterministic Hypothesis property-based regression suite for canonical digests and token tamper resistance (#35, @amirplop).
- Stdlib-only token and 100k-row tabular microbenchmarks under `benchmarks/` (#36, @amirplop).
- `docs/threat-model.md` documenting trust boundaries and non-goals (#37, @amirplop).
- Optional Redis Cluster / Valkey `hash_tag` key prefix support on `RedisReplayStore` (#38, @amirplop).
- `CasbinPolicy` — optional, fail-closed domain-aware `AccessPolicy` adapter (`mcp-hitl-guard[casbin]`) (#39, @amirplop).
- `SafeJsonlView` — bounded, depth-checked, schema-projected JSON Lines search (#40, @amirplop).
- End-to-end runnable official MCP SDK purchase-order example under `examples/` (#41, @amirplop).
- `PostgresReplayStore` — transactional `INSERT ... ON CONFLICT` replay store (`mcp-hitl-guard[postgres]`) (#42, @amirplop).
- `SafeXlsxView` — read-only (`read_only=True, data_only=True`) bounded XLSX sheet and row search that refuses macros, embedded objects, and external links (`mcp-hitl-guard[xlsx]`) (#43, @FuzzyLogic112).
- `ScopeContextMiddleware` and `current_scope_context()` pure-ASGI middleware (`contrib/asgi.py`) (#44, @Sumitsingh-dev1).
- `mcp-hitl-guard inspect` CLI entry point for non-redeeming token inspection (#45, @Wareeday).

### Fixed
- Strip `\x00` bytes and reject NUL delimiters prior to `csv.DictReader` for Python 3.10 compatibility in `SafeTabularView`.
- Reject non-ASCII token segments and non-finite / out-of-range expiry timestamps cleanly in `SignedConfirmationManager.verify_and_redeem` and `mcp-hitl-guard inspect`.

## [0.2.0] - 2026-12-10

### Added
- `SQLiteReplayStore` — persistent single-use `jti` tracking with SQLite WAL (#6, @Alberto7131).
- `RedisReplayStore` — atomic `SET NX PX` replay store and a `ttl_margin_ms` option (#7, @itsjobangrewal). Install with `pip install mcp-hitl-guard[redis]`.
- `SafeTabularView.format_json` and `SafeTabularView.format_markdown` for sanitized projected search results (#14, @felix-windsor).
- GitHub Actions workflow for PyPI Trusted Publishing on release.

## [0.1.0] - 2026-12-09

### Added
- `SignedConfirmationManager` HMAC-signed, payload-bound, single-use confirmation tokens.
- `guard_mcp_write` decorator, `ScopeContext`, `AccessPolicy` and `StaticRolePolicy`.
- `SafeTabularView` bounded, sanitized CSV search.
