# Local microbenchmarks

From a checkout with `uv` installed:

```sh
uv sync --extra dev
uv run python benchmarks/bench_tokens.py
uv run python benchmarks/bench_tabular.py
```

Both scripts use only the standard library and this package. They print the Python
version, platform, sample count, median and inclusive interpolated p95. Override
`--samples` (at least 2) for a shorter smoke run or a longer measurement. Warmup
samples are discarded. No real keys, data, network services or extra benchmark
dependencies are required. These scripts are deliberately outside the CI test run.

- **Tokens:** 100 warmup iterations, then 1,000 samples by default. Issue includes
  argument hashing, nonce generation and signing. Verify includes signature and
  claim checks plus redemption, with a fresh in-memory replay store per sample.
  Manager setup and token issuance are excluded from the verify timing. The fixed
  clock prevents expiry from changing the workload; replay-store growth is not
  measured. The signing key is public test data, never a deployment key.
- **Tabular search:** 3 warmup iterations, then 30 samples by default. The fixture
  contains 100,000 synthetic rows, a 100,000-row ingestion bound, two projected
  columns, an 80-character cell cap and a 10-result limit. A no-match query scans
  every retained row. CSV construction, parsing and sanitization are excluded from
  the search timing; a matching query can exit earlier and will have different cost.

Compare runs on the same machine, Python version and power/load conditions.
Timings are observations, not pass/fail thresholds or production guarantees.
