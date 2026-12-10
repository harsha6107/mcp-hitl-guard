"""Measure bounded search over 100,000 synthetic rows; construction is not timed."""

import argparse
import platform
import statistics
import time

from mcp_hitl_guard import SafeTabularView


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=30)
    args = parser.parse_args()
    if args.samples < 2:
        parser.error("--samples must be at least 2")

    rows = 100_000
    text = "sku,description\n" + "".join(f"SKU-{i},bearing part {i}\n" for i in range(rows))
    view = SafeTabularView(
        text, allowed_columns=("sku", "description"), max_rows_scanned=rows, max_cell_chars=80
    )
    samples: list[float] = []
    warmup = 3
    for index in range(warmup + args.samples):
        start = time.perf_counter()
        # No matches: exercise the full scan rather than the result-limit early exit.
        result = view.search("absent-query", limit=10)
        elapsed = time.perf_counter() - start
        if result.rows or result.total_scanned != rows:
            raise RuntimeError("Unexpected search result")
        if index >= warmup:
            samples.append(elapsed)

    median = statistics.median(samples) * 1000
    p95 = statistics.quantiles(samples, n=100, method="inclusive")[94] * 1000
    print(f"Python {platform.python_version()} / {platform.platform()}")
    print(
        f"rows={rows}, scan_bound={rows}, result_limit=10, samples={args.samples}, warmup={warmup}"
    )
    print(f"search (no matches): median={median:.3f} ms, p95={p95:.3f} ms")


if __name__ == "__main__":
    main()
