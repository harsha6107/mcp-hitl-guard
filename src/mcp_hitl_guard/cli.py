"""Command line helpers for debugging confirmation tokens without redeeming them."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import os
import sys
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from importlib import metadata

from mcp_hitl_guard import __version__
from mcp_hitl_guard.tokens import canonical_args_digest

_MAX_STDIN_CHARS = 16_384


def _version() -> str:
    try:
        return metadata.version("mcp-hitl-guard")
    except metadata.PackageNotFoundError:
        return __version__


def _decode_payload(payload_b64: str) -> dict[str, object] | None:
    """Decode the base64url JSON payload segment, or return None if malformed."""
    padding = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((payload_b64 + padding).encode("ascii"))
        claims = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    return claims


def _signature_valid(payload_b64: str, provided_sig: str, secret: str) -> bool:
    """Check the HMAC-SHA256 signature over the payload segment in constant time."""
    if not payload_b64.isascii() or not provided_sig.isascii():
        return False
    digest = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256)
    expected = base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(expected, provided_sig)


def _fail(message: str, code: int, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"error": message}), file=sys.stderr)
    else:
        print(f"error: {message}", file=sys.stderr)
    return code


def _parse_args_json(raw: str) -> dict[str, object] | None:
    """Parse ``--args-json`` as a strict JSON object without non-finite constants."""

    def _reject_constant(_value: str) -> None:
        raise ValueError("non-finite JSON constant")

    try:
        parsed = json.loads(raw, parse_constant=_reject_constant)
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def _inspect(
    token: str,
    secret_env: str,
    fallback_secret_envs: Sequence[str] = (),
    as_json: bool = False,
    args_json: str | None = None,
) -> int:
    secrets: list[str] = []
    for var in (secret_env, *fallback_secret_envs):
        secret = os.environ.get(var)
        if not secret:
            return _fail(f"environment variable {var} is not set or empty", 2, as_json)
        secrets.append(secret)

    parsed_args: dict[str, object] | None = None
    if args_json is not None:
        parsed_args = _parse_args_json(args_json)
        if parsed_args is None:
            return _fail(
                "--args-json must be a valid JSON object without non-finite constants",
                2,
                as_json,
            )

    if token == "-":
        try:
            raw = sys.stdin.read(_MAX_STDIN_CHARS + 1)
        except (OSError, ValueError):
            return _fail("could not read token from stdin", 1, as_json)
        if len(raw) > _MAX_STDIN_CHARS:
            return _fail(f"stdin exceeds {_MAX_STDIN_CHARS} characters", 1, as_json)
        token = raw.strip()
        if not token or any(char.isspace() for char in token):
            return _fail("stdin must contain a single token without whitespace", 1, as_json)

    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "hitl1" or not parts[1] or not parts[2]:
        return _fail("token must follow 'hitl1.<payload>.<signature>' format", 1, as_json)

    _, payload_b64, provided_sig = parts
    claims = _decode_payload(payload_b64)
    if claims is None:
        return _fail("token payload is not valid base64url JSON", 1, as_json)

    tool = claims.get("tool")
    workspace = claims.get("ws")
    actor = claims.get("sub")
    expires_at = claims.get("exp")
    if (
        not isinstance(tool, str)
        or not isinstance(workspace, str)
        or not isinstance(actor, str)
        or not isinstance(expires_at, (int, float))
        or isinstance(expires_at, bool)
        or not math.isfinite(float(expires_at))
    ):
        return _fail("token payload is missing required claims", 1, as_json)

    expired = time.time() >= float(expires_at)
    try:
        expiry_iso = datetime.fromtimestamp(float(expires_at), tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return _fail("token payload exp timestamp is out of range", 1, as_json)

    issued_at = claims.get("iat")
    if not isinstance(issued_at, (int, float)) or isinstance(issued_at, bool):
        return _fail("token payload is missing or invalid iat claim", 1, as_json)
    try:
        issued_float = float(issued_at)
        if not math.isfinite(issued_float):
            return _fail("token payload iat timestamp must be finite", 1, as_json)
        issued_iso = datetime.fromtimestamp(issued_float, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return _fail("token payload iat timestamp is out of range", 1, as_json)

    args_sha256 = claims.get("sha")
    if (
        not isinstance(args_sha256, str)
        or len(args_sha256) != 64
        or not all(char in "0123456789abcdef" for char in args_sha256)
    ):
        return _fail("token payload is missing or invalid sha claim", 1, as_json)

    matches = [_signature_valid(payload_b64, provided_sig, secret) for secret in secrets]
    valid_signature = any(matches)

    args_match: bool | None = None
    if parsed_args is not None:
        expected_sha = canonical_args_digest(parsed_args)
        args_match = hmac.compare_digest(expected_sha, args_sha256)

    if not valid_signature:
        status, code = "invalid signature", 1
    elif expired:
        status, code = "expired", 1
    elif args_match is False:
        status, code = "args mismatch", 1
    else:
        status, code = "valid", 0

    if as_json:
        result: dict[str, object] = {
            "tool": tool,
            "workspace": workspace,
            "actor": actor,
            "issued_at": issued_iso,
            "expires_at": expiry_iso,
            "args_sha256": args_sha256,
            "signature_valid": valid_signature,
            "status": status,
        }
        if args_match is not None:
            result["args_match"] = args_match
        print(json.dumps(result))
    else:
        print(f"tool: {tool}")
        print(f"workspace: {workspace}")
        print(f"actor: {actor}")
        print(f"issued_at: {issued_iso}")
        print(f"expires_at: {expiry_iso}")
        print(f"args_sha256: {args_sha256}")
        if args_match is not None:
            print(f"args_match: {'true' if args_match else 'false'}")
        print(f"signature: {'valid' if valid_signature else 'invalid'}")
        print(f"status: {status}")
    return code


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``mcp-hitl-guard`` console script."""
    parser = argparse.ArgumentParser(
        prog="mcp-hitl-guard",
        description="Debug human-in-the-loop confirmation tokens.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Decode a confirmation token and verify its signature and expiry.",
    )
    inspect_parser.add_argument(
        "token", help="The confirmation token to inspect, or '-' to read it from stdin."
    )
    inspect_parser.add_argument(
        "--json",
        action="store_true",
        help="Print the result as JSON instead of text.",
    )
    inspect_parser.add_argument(
        "--secret-env",
        required=True,
        metavar="VAR",
        help="Name of the environment variable holding the signing secret.",
    )
    inspect_parser.add_argument(
        "--fallback-secret-env",
        action="append",
        default=[],
        metavar="VAR",
        help="Name of an environment variable holding a fallback signing secret (repeatable).",
    )
    inspect_parser.add_argument(
        "--args-json",
        default=None,
        metavar="JSON",
        help="Optional JSON object of tool arguments to verify against args_sha256.",
    )

    args = parser.parse_args(argv)
    if args.command == "inspect":
        return _inspect(
            args.token,
            args.secret_env,
            fallback_secret_envs=args.fallback_secret_env,
            as_json=args.json,
            args_json=args.args_json,
        )
    parser.error(f"unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
