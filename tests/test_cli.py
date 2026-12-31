"""Tests for the ``mcp-hitl-guard`` CLI."""

from __future__ import annotations

import base64
import io
import json
import sys
import time
from datetime import datetime, timezone
from importlib import metadata

import pytest

from mcp_hitl_guard import SignedConfirmationManager, __version__
from mcp_hitl_guard.cli import main
from mcp_hitl_guard.tokens import ConfirmationChallenge

SECRET = "cli-test-secret-at-least-16-bytes"
SECRET_ENV = "MCP_HITL_GUARD_TEST_SECRET"
FALLBACK_SECRET_1 = "cli-test-fallback-1-at-least-16-bytes"
FALLBACK_SECRET_2 = "cli-test-fallback-2-at-least-16-bytes"
FALLBACK_ENV_1 = "MCP_HITL_GUARD_TEST_FALLBACK_1"
FALLBACK_ENV_2 = "MCP_HITL_GUARD_TEST_FALLBACK_2"


@pytest.mark.parametrize("installed_version", ["1.2.3rc1", None])
def test_version(
    installed_version: str | None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def lookup(name: str) -> str:
        assert name == "mcp-hitl-guard"
        if installed_version is None:
            raise metadata.PackageNotFoundError(name)
        return installed_version

    monkeypatch.setattr(metadata, "version", lookup)
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    captured = capsys.readouterr()
    assert exc.value.code == 0
    assert captured.out == f"mcp-hitl-guard {installed_version or __version__}\n"
    assert captured.err == ""


def _issue_token(*, clock_offset: float = 0.0) -> str:
    manager = SignedConfirmationManager(
        SECRET,
        ttl_seconds=300.0,
        clock=lambda: time.time() + clock_offset,
    )
    challenge = manager.issue(
        tool_name="approve_po",
        arguments={"order_id": "PO-104"},
        workspace_id="ws_1",
        actor_id="user_9",
    )
    return challenge.token


def test_inspect_valid_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    token = _issue_token()

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "tool: approve_po" in captured.out
    assert "workspace: ws_1" in captured.out
    assert "actor: user_9" in captured.out
    assert "expires_at:" in captured.out
    assert "signature: valid" in captured.out
    assert "status: valid" in captured.out
    assert SECRET not in captured.out
    assert SECRET not in captured.err


def test_inspect_expired_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    token = _issue_token(clock_offset=-3600.0)

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "signature: valid" in captured.out
    assert "status: expired" in captured.out
    assert captured.err == ""
    assert SECRET not in captured.out


def test_inspect_invalid_signature(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wrong_secret = "a-different-secret-value-16-plus"
    monkeypatch.setenv(SECRET_ENV, wrong_secret)
    token = _issue_token()

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "tool: approve_po" in captured.out
    assert "signature: invalid" in captured.out
    assert "status: invalid signature" in captured.out
    assert captured.err == ""
    assert SECRET not in captured.out
    assert wrong_secret not in captured.out


def test_inspect_tampered_signature(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    prefix, payload, signature = _issue_token().split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered = ".".join([prefix, payload, flipped])

    exit_code = main(["inspect", tampered, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "signature: invalid" in captured.out


def test_inspect_malformed_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)

    exit_code = main(["inspect", "not-a-token", "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "error: token must follow" in captured.err
    assert captured.out == ""
    assert SECRET not in captured.err


@pytest.mark.parametrize(
    "payload",
    [
        "a",  # invalid base64url length
        base64.urlsafe_b64encode(b"not JSON").decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(b"[]").decode("ascii").rstrip("="),
    ],
    ids=["malformed-base64", "non-json", "non-object-json"],
)
def test_inspect_malformed_payload(
    payload: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    _, _, signature = _issue_token().split(".")

    exit_code = main(["inspect", f"hitl1.{payload}.{signature}", "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err == "error: token payload is not valid base64url JSON\n"
    assert captured.out == ""


@pytest.mark.parametrize("secret_value", [None, ""], ids=["unset", "empty"])
def test_inspect_missing_secret_env(
    secret_value: str | None, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if secret_value is None:
        monkeypatch.delenv(SECRET_ENV, raising=False)
    else:
        monkeypatch.setenv(SECRET_ENV, secret_value)
    token = _issue_token()

    exit_code = main(["inspect", token, "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.err == f"error: environment variable {SECRET_ENV} is not set or empty\n"
    assert captured.out == ""
    assert SECRET not in captured.err


def test_inspect_non_ascii_signature_returns_exit_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    prefix, payload, _ = _issue_token().split(".")

    exit_code = main(["inspect", f"{prefix}.{payload}.é", "--secret-env", SECRET_ENV])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "signature: invalid" in captured.out
    assert "status: invalid signature" in captured.out
    assert SECRET not in captured.out


def test_inspect_non_finite_or_overflow_exp_returns_exit_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    _, _, sig = _issue_token().split(".")

    nan_payload = base64.urlsafe_b64encode(b'{"tool":"t","ws":"w","sub":"a","exp":NaN}')
    nan_b64 = nan_payload.rstrip(b"=").decode("ascii")
    assert main(["inspect", f"hitl1.{nan_b64}.{sig}", "--secret-env", SECRET_ENV]) == 1
    assert "error:" in capsys.readouterr().err

    overflow_payload = base64.urlsafe_b64encode(
        json.dumps({"tool": "t", "ws": "w", "sub": "a", "exp": 1e300}).encode("utf-8")
    )
    overflow_b64 = overflow_payload.rstrip(b"=").decode("ascii")
    assert main(["inspect", f"hitl1.{overflow_b64}.{sig}", "--secret-env", SECRET_ENV]) == 1
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--help"], "inspect"),
        (["inspect", "--help"], "--secret-env"),
        (["inspect", "--help"], "--fallback-secret-env"),
        (["inspect", "--help"], "--args-json"),
    ],
    ids=["top-level", "inspect", "inspect-fallback", "inspect-args-json"],
)
def test_cli_help(
    argv: list[str],
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(SECRET_ENV, raising=False)

    with pytest.raises(SystemExit) as exc_info:
        main(argv)

    captured = capsys.readouterr()
    assert exc_info.value.code == 0
    assert "usage: mcp-hitl-guard" in captured.out
    assert expected in captured.out
    assert captured.err == ""


def test_inspect_json_valid_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    code = main(["inspect", _issue_token(), "--secret-env", SECRET_ENV, "--json"])
    captured = capsys.readouterr()
    assert code == 0
    data = json.loads(captured.out)
    assert data["tool"] == "approve_po"
    assert data["workspace"] == "ws_1"
    assert data["actor"] == "user_9"
    assert data["signature_valid"] is True
    assert data["status"] == "valid"
    assert SECRET not in captured.out and SECRET not in captured.err


def test_inspect_json_expired_and_invalid(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    code = main(["inspect", _issue_token(clock_offset=-3600), "--secret-env", SECRET_ENV, "--json"])
    assert code == 1
    assert json.loads(capsys.readouterr().out)["status"] == "expired"
    monkeypatch.setenv(SECRET_ENV, "wrong-secret-value")
    code = main(["inspect", _issue_token(), "--secret-env", SECRET_ENV, "--json"])
    captured = capsys.readouterr()
    assert code == 1
    data = json.loads(captured.out)
    assert data["signature_valid"] is False
    assert data["status"] == "invalid signature"
    assert "wrong-secret-value" not in captured.out


def test_inspect_json_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    code = main(["inspect", "not-a-token", "--secret-env", SECRET_ENV, "--json"])
    captured = capsys.readouterr()
    assert code == 1 and captured.out == ""
    assert "error" in json.loads(captured.err)
    monkeypatch.delenv(SECRET_ENV, raising=False)
    code = main(["inspect", _issue_token(), "--secret-env", SECRET_ENV, "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "error" in json.loads(captured.err)
    assert SECRET not in captured.err


def _issue_challenge(
    *,
    secret: str = SECRET,
    clock_offset: float = 0.0,
) -> ConfirmationChallenge:
    manager = SignedConfirmationManager(
        secret,
        ttl_seconds=300.0,
        clock=lambda: time.time() + clock_offset,
    )
    return manager.issue(
        tool_name="approve_po",
        arguments={"order_id": "PO-104"},
        workspace_id="ws_1",
        actor_id="user_9",
    )


def _encode_payload(raw_bytes: bytes) -> str:
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_outputs_exact_issued_at_and_args_sha256(
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    challenge = _issue_challenge()
    expected_issued = datetime.fromtimestamp(challenge.issued_at, tz=timezone.utc).isoformat()
    expected_expires = datetime.fromtimestamp(challenge.expires_at, tz=timezone.utc).isoformat()
    argv = ["inspect", challenge.token, "--secret-env", SECRET_ENV]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 0
    assert captured.err == ""
    assert SECRET not in captured.out
    if as_json:
        data = json.loads(captured.out)
        assert data == {
            "tool": "approve_po",
            "workspace": "ws_1",
            "actor": "user_9",
            "issued_at": expected_issued,
            "expires_at": expected_expires,
            "args_sha256": challenge.args_sha256,
            "signature_valid": True,
            "status": "valid",
        }
    else:
        assert "tool: approve_po\n" in captured.out
        assert "workspace: ws_1\n" in captured.out
        assert "actor: user_9\n" in captured.out
        assert f"issued_at: {expected_issued}\n" in captured.out
        assert f"expires_at: {expected_expires}\n" in captured.out
        assert f"args_sha256: {challenge.args_sha256}\n" in captured.out
        assert "signature: valid\n" in captured.out
        assert "status: valid\n" in captured.out


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    ("signing_secret", "clock_offset", "expected_code", "expected_status"),
    [
        (SECRET, 0.0, 0, "valid"),
        (FALLBACK_SECRET_1, 0.0, 0, "valid"),
        (FALLBACK_SECRET_2, 0.0, 0, "valid"),
        (FALLBACK_SECRET_1, -3600.0, 1, "expired"),
        (FALLBACK_SECRET_2, -3600.0, 1, "expired"),
    ],
    ids=[
        "primary-valid",
        "fallback1-valid",
        "fallback2-valid",
        "fallback1-expired",
        "fallback2-expired",
    ],
)
def test_inspect_fallback_secret_env_rotation(
    signing_secret: str,
    clock_offset: float,
    expected_code: int,
    expected_status: str,
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    monkeypatch.setenv(FALLBACK_ENV_1, FALLBACK_SECRET_1)
    monkeypatch.setenv(FALLBACK_ENV_2, FALLBACK_SECRET_2)
    challenge = _issue_challenge(secret=signing_secret, clock_offset=clock_offset)
    argv = [
        "inspect",
        challenge.token,
        "--secret-env",
        SECRET_ENV,
        "--fallback-secret-env",
        FALLBACK_ENV_1,
        "--fallback-secret-env",
        FALLBACK_ENV_2,
    ]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == expected_code
    assert captured.err == ""
    for secret in (SECRET, FALLBACK_SECRET_1, FALLBACK_SECRET_2):
        assert secret not in captured.out
        assert secret not in captured.err
    if as_json:
        data = json.loads(captured.out)
        assert data["signature_valid"] is True
        assert data["status"] == expected_status
        assert data["args_sha256"] == challenge.args_sha256
    else:
        assert "signature: valid" in captured.out
        assert f"status: {expected_status}" in captured.out


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_fallback_secret_env_single_and_unmatched(
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    monkeypatch.setenv(FALLBACK_ENV_1, FALLBACK_SECRET_1)
    unmatched_secret = "completely-unrelated-secret-16-plus"

    fallback_token = _issue_challenge(secret=FALLBACK_SECRET_1).token
    argv_valid = [
        "inspect",
        fallback_token,
        "--secret-env",
        SECRET_ENV,
        "--fallback-secret-env",
        FALLBACK_ENV_1,
    ]
    if as_json:
        argv_valid.append("--json")
    assert main(argv_valid) == 0
    captured = capsys.readouterr()
    assert SECRET not in captured.out and FALLBACK_SECRET_1 not in captured.out

    wrong_token = _issue_challenge(secret=unmatched_secret).token
    argv_invalid = [
        "inspect",
        wrong_token,
        "--secret-env",
        SECRET_ENV,
        "--fallback-secret-env",
        FALLBACK_ENV_1,
    ]
    if as_json:
        argv_invalid.append("--json")
    assert main(argv_invalid) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    for secret in (SECRET, FALLBACK_SECRET_1, unmatched_secret):
        assert secret not in captured.out
        assert secret not in captured.err
    if as_json:
        data = json.loads(captured.out)
        assert data["signature_valid"] is False
        assert data["status"] == "invalid signature"
    else:
        assert "signature: invalid" in captured.out
        assert "status: invalid signature" in captured.out


@pytest.mark.parametrize("fallback_value", [None, ""], ids=["unset", "empty"])
@pytest.mark.parametrize(
    "token_arg",
    ["valid-token", "-", "not-a-token"],
    ids=["arg", "stdin", "bad"],
)
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_missing_or_empty_fallback_secret_env_returns_exit_2(
    fallback_value: str | None,
    token_arg: str,
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    monkeypatch.setenv(FALLBACK_ENV_1, FALLBACK_SECRET_1)
    if fallback_value is None:
        monkeypatch.delenv(FALLBACK_ENV_2, raising=False)
    else:
        monkeypatch.setenv(FALLBACK_ENV_2, fallback_value)
    if token_arg == "valid-token":
        token_arg = _issue_token()
    elif token_arg == "-":
        # Unreadable stream proves env validation runs before reading stdin.
        closed = io.StringIO()
        closed.close()
        monkeypatch.setattr(sys, "stdin", closed)

    argv = [
        "inspect",
        token_arg,
        "--secret-env",
        SECRET_ENV,
        "--fallback-secret-env",
        FALLBACK_ENV_1,
        "--fallback-secret-env",
        FALLBACK_ENV_2,
    ]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert SECRET not in captured.err
    assert FALLBACK_SECRET_1 not in captured.err
    expected_msg = f"environment variable {FALLBACK_ENV_2} is not set or empty"
    if as_json:
        assert json.loads(captured.err) == {"error": expected_msg}
    else:
        assert captured.err == f"error: {expected_msg}\n"


@pytest.mark.parametrize(
    "raw_payload",
    [
        f'{{"tool":"t","ws":"w","sub":"a","exp":4102444800,"sha":"{"a" * 64}"}}'.encode(),
        json.dumps(
            {"tool": "t", "ws": "w", "sub": "a", "exp": 4102444800, "iat": True, "sha": "a" * 64}
        ).encode("utf-8"),
        json.dumps(
            {
                "tool": "t",
                "ws": "w",
                "sub": "a",
                "exp": 4102444800,
                "iat": "1700000000",
                "sha": "a" * 64,
            }
        ).encode("utf-8"),
        f'{{"tool":"t","ws":"w","sub":"a","exp":4102444800,"iat":NaN,"sha":"{"a" * 64}"}}'.encode(),
        (
            f'{{"tool":"t","ws":"w","sub":"a","exp":4102444800,"iat":Infinity,"sha":"{"a" * 64}"}}'
        ).encode(),
        json.dumps(
            {"tool": "t", "ws": "w", "sub": "a", "exp": 4102444800, "iat": 1e300, "sha": "a" * 64}
        ).encode("utf-8"),
        (
            '{"tool":"t","ws":"w","sub":"a","exp":4102444800,'
            + f'"iat":{10**400},"sha":"{"a" * 64}"}}'
        ).encode(),
    ],
    ids=[
        "missing-iat",
        "bool-iat",
        "str-iat",
        "nan-iat",
        "inf-iat",
        "overflow-float-iat",
        "huge-int-iat",
    ],
)
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_invalid_iat_returns_exit_1(
    raw_payload: bytes,
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    _, _, sig = _issue_token().split(".")
    payload_b64 = _encode_payload(raw_payload)
    argv = ["inspect", f"hitl1.{payload_b64}.{sig}", "--secret-env", SECRET_ENV]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert SECRET not in captured.err
    if as_json:
        assert "iat" in json.loads(captured.err)["error"]
    else:
        assert captured.err.startswith("error: ") and "iat" in captured.err


@pytest.mark.parametrize(
    "raw_payload",
    [
        json.dumps(
            {"tool": "t", "ws": "w", "sub": "a", "exp": 4102444800, "iat": 1700000000}
        ).encode("utf-8"),
        json.dumps(
            {
                "tool": "t",
                "ws": "w",
                "sub": "a",
                "exp": 4102444800,
                "iat": 1700000000,
                "sha": 12345,
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "tool": "t",
                "ws": "w",
                "sub": "a",
                "exp": 4102444800,
                "iat": 1700000000,
                "sha": "a" * 63,
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "tool": "t",
                "ws": "w",
                "sub": "a",
                "exp": 4102444800,
                "iat": 1700000000,
                "sha": "a" * 65,
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "tool": "t",
                "ws": "w",
                "sub": "a",
                "exp": 4102444800,
                "iat": 1700000000,
                "sha": "g" * 64,
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "tool": "t",
                "ws": "w",
                "sub": "a",
                "exp": 4102444800,
                "iat": 1700000000,
                "sha": "A" * 64,
            }
        ).encode("utf-8"),
    ],
    ids=[
        "missing-sha",
        "non-str-sha",
        "short-sha",
        "long-sha",
        "non-hex-sha",
        "uppercase-hex-sha",
    ],
)
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_invalid_sha_returns_exit_1(
    raw_payload: bytes,
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    _, _, sig = _issue_token().split(".")
    payload_b64 = _encode_payload(raw_payload)
    argv = ["inspect", f"hitl1.{payload_b64}.{sig}", "--secret-env", SECRET_ENV]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert SECRET not in captured.err
    if as_json:
        assert "sha" in json.loads(captured.err)["error"]
    else:
        assert captured.err.startswith("error: ") and "sha" in captured.err


def test_inspect_empty_fallback_env_name_returns_exit_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)

    exit_code = main(
        ["inspect", _issue_token(), "--secret-env", SECRET_ENV, "--fallback-secret-env", ""]
    )

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert captured.err == "error: environment variable  is not set or empty\n"
    assert SECRET not in captured.err


def _issue_challenge_with_args(
    arguments: dict[str, object],
    *,
    secret: str = SECRET,
    clock_offset: float = 0.0,
) -> ConfirmationChallenge:
    manager = SignedConfirmationManager(
        secret,
        ttl_seconds=300.0,
        clock=lambda: time.time() + clock_offset,
    )
    return manager.issue(
        tool_name="approve_po",
        arguments=arguments,
        workspace_id="ws_1",
        actor_id="user_9",
    )


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_args_json_match_key_order_independent(
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    challenge = _issue_challenge_with_args(
        {"order_id": "PO-104", "meta": {"region": "eu", "note": "café"}}
    )
    reordered = json.dumps(
        {"meta": {"note": "café", "region": "eu"}, "order_id": "PO-104"},
        ensure_ascii=False,
    )
    argv = [
        "inspect",
        challenge.token,
        "--secret-env",
        SECRET_ENV,
        "--args-json",
        reordered,
    ]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 0
    assert captured.err == ""
    assert SECRET not in captured.out
    if as_json:
        data = json.loads(captured.out)
        assert data["args_match"] is True
        assert data["status"] == "valid"
        assert data["signature_valid"] is True
    else:
        assert "args_match: true\n" in captured.out
        assert "status: valid\n" in captured.out


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_args_json_mismatch_returns_exit_1(
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    challenge = _issue_challenge_with_args({"order_id": "PO-104", "amount": 100})
    sensitive_value = "TOP-SECRET-PAYLOAD-VALUE"
    mismatched = json.dumps({"order_id": "PO-104", "amount": 999, "note": sensitive_value})
    argv = [
        "inspect",
        challenge.token,
        "--secret-env",
        SECRET_ENV,
        "--args-json",
        mismatched,
    ]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err == ""
    assert SECRET not in captured.out
    assert sensitive_value not in captured.out
    if as_json:
        data = json.loads(captured.out)
        assert data["args_match"] is False
        assert data["signature_valid"] is True
        assert data["status"] == "args mismatch"
    else:
        assert "args_match: false\n" in captured.out
        assert "signature: valid\n" in captured.out
        assert "status: args mismatch\n" in captured.out


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
@pytest.mark.parametrize(
    ("signing_secret", "clock_offset", "expected_status"),
    [
        (SECRET, -3600.0, "expired"),
        ("wrong-secret-value-at-least-16-b", 0.0, "invalid signature"),
    ],
    ids=["expired-beats-mismatch", "invalid-sig-beats-mismatch"],
)
def test_inspect_args_json_status_precedence(
    signing_secret: str,
    clock_offset: float,
    expected_status: str,
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    challenge = _issue_challenge_with_args(
        {"order_id": "PO-104"},
        secret=signing_secret,
        clock_offset=clock_offset,
    )
    argv = [
        "inspect",
        challenge.token,
        "--secret-env",
        SECRET_ENV,
        "--args-json",
        '{"order_id": "DIFFERENT"}',
    ]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.err == ""
    if as_json:
        data = json.loads(captured.out)
        assert data["args_match"] is False
        assert data["status"] == expected_status
    else:
        assert "args_match: false\n" in captured.out
        assert f"status: {expected_status}\n" in captured.out


@pytest.mark.parametrize(
    "bad_json",
    [
        "not-json-secret-value",
        "[]",
        '"a-string"',
        "123",
        "true",
        "null",
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
    ],
    ids=[
        "invalid-json",
        "array",
        "string",
        "number",
        "bool",
        "null",
        "nan",
        "infinity",
        "neg-infinity",
    ],
)
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_inspect_invalid_args_json_returns_exit_2(
    bad_json: str,
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(SECRET_ENV, SECRET)
    token = _issue_token()
    argv = ["inspect", token, "--secret-env", SECRET_ENV, "--args-json", bad_json]
    if as_json:
        argv.append("--json")

    exit_code = main(argv)

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert SECRET not in captured.err
    assert "not-json-secret-value" not in captured.err
    if as_json:
        err = json.loads(captured.err)["error"]
        assert "--args-json" in err
    else:
        assert captured.err.startswith("error: --args-json")
