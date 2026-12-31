# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.0] - 2026-12-31

### Added
- `InMemoryReplayStore.prune_expired()` and `InMemoryReplayStore.active_count()` maintenance helpers (#91, #101, @rahulreddy7).
- `SafeJsonlView.from_bytes()` with BOM handling and a `max_bytes` limit (#88, #102, @Akash-C17), and `SafeJsonlView.from_path()` for regular files (#105, #111, @wuqi296441342).
- `SafeTabularView.from_tsv_bytes()` and `SafeTabularView.from_tsv_path()` (#108, #112, @Saksham576).
- `mcp-hitl-guard inspect --fallback-secret-env` (repeatable) to check tokens signed with a rotated secret (#92, #103, @firefly293).
- `mcp-hitl-guard inspect --args-json` to check whether tool arguments match the token's argument digest (#107, #110, @4104182).

### Changed
- `mcp-hitl-guard inspect` now also prints `issued_at` and `args_sha256`, in both text and `--json` output, and exits with code 1 when a token's `iat` or `sha` claim is missing or invalid (#92, #103, @firefly293).

## [0.4.0] - 2026-12-28

### Added
- `ConfirmationChallenge.expires_in()` and `format_prompt_summary()` helpers (#76, @Pybsama).
- `SafeTabularView.from_bytes()` (with BOM handling) and `SafeTabularView.from_path()` (#74, @hunkyukang; #97, @Akash-C17).
- `SafeXlsxView.format_json()` / `format_markdown()` and `SafeXlsxView.from_path()` (#79, @Ganeshredd; #99, @bhumika-231206).
- `SafeXlsxView` `max_entries` limit (#99, @bhumika-231206).
- `mcp-hitl-guard inspect --json` machine-readable output (#77, @Hadikashif456) and `inspect -` to read from stdin (#98, @loaff123).
- `redact_params` option and bounded default approval summaries (#100, @rahulreddy7).
- `SECURITY.md` with private vulnerability reporting (#75, @MuhammadArsalanSiddique).
- Documentation: token, scope and tabular guides, issue forms, quickstart (#78, #80, #81, #82, #83, @Ganeshredd).
- Additional tests: WebSocket/nested ASGI and Hypothesis policy-composition (#72, #73, @Ganeshredd).

### Changed
- `InMemoryReplayStore` now refuses a fresh redemption with the new exported
  `ReplayStoreFullError` when it holds `max_entries` unexpired nonces, instead of
  evicting the nonce closest to expiry (which let that token be redeemed twice).
  Expired nonces are still pruned first, and a replay while full still returns
  `False` (#85, #87, @gravion-ux).
- A non-string `workspace_param` now raises `TypeError` (#96, @elmehdibajji45-lang).

### Security
- `ConfirmationChallenge` `repr` no longer includes the signed confirmation token (#71, @Ganeshredd).
- XLSX ZIP decompression is bounded by streamed bytes read rather than spoofable `ZipInfo` sizes (#99, @bhumika-231206).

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
