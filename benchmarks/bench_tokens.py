"""Stdlib-only issue and redeem latency measurements; run outside the CI suite."""

import argparse
import platform
import statistics
import time

from mcp_hitl_guard import SignedConfirmationManager

_TEST_KEY = "public-benchmark-only-signing-key"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=1000)
    args = parser.parse_args()
    if args.samples < 2:
        parser.error("--samples must be at least 2")

    issue_times: list[float] = []
    verify_times: list[float] = []
    issuer = SignedConfirmationManager(_TEST_KEY, clock=lambda: 1_700_000_000.0)
    arguments = {"record_id": "example-42", "enabled": True}
    warmup = 100
    for index in range(warmup + args.samples):
        start = time.perf_counter()
        challenge = issuer.issue(
            tool_name="example", arguments=arguments, workspace_id="workspace", actor_id="actor"
        )
        issued = time.perf_counter() - start

        # Fresh replay state per sample; verifier setup is outside the measured interval.
        verifier = SignedConfirmationManager(_TEST_KEY, clock=lambda: 1_700_000_000.0)
        start = time.perf_counter()
        verified = verifier.verify_and_redeem(
            challenge.token,
            tool_name="example",
            arguments=arguments,
            workspace_id="workspace",
            actor_id="actor",
        )
        elapsed = time.perf_counter() - start
        if verified.nonce != challenge.nonce:
            raise RuntimeError("Unexpected verification result")
        if index >= warmup:
            issue_times.append(issued)
            verify_times.append(elapsed)

    print(f"Python {platform.python_version()} / {platform.platform()}")
    print(f"samples={args.samples}, warmup={warmup}, fresh verification replay state")
    for name, values in (("issue", issue_times), ("verify", verify_times)):
        median = statistics.median(values) * 1_000_000
        p95 = statistics.quantiles(values, n=100, method="inclusive")[94] * 1_000_000
        print(f"{name}: median={median:.3f} us, p95={p95:.3f} us")


if __name__ == "__main__":
    main()
