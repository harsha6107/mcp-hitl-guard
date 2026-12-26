"""Offline coverage for inspect's stdin input."""

from __future__ import annotations

import io
import json
import sys

import pytest

from mcp_hitl_guard import SignedConfirmationManager
from mcp_hitl_guard.cli import main

SECRET_ENV = "MCP_HITL_GUARD_TEST_SECRET"
ARGS = ["inspect", "-", "--secret-env", SECRET_ENV]


@pytest.fixture
def secret(monkeypatch: pytest.MonkeyPatch) -> str:
    value = "stdin-test-secret-at-least-16-bytes"
    monkeypatch.setenv(SECRET_ENV, value)
    return value


@pytest.fixture
def token(secret: str) -> str:
    return (
        SignedConfirmationManager(secret)
        .issue(tool_name="approve_po", arguments={}, workspace_id="ws_1", actor_id="user_9")
        .token
    )


@pytest.mark.parametrize("padding", ["", "\n", "\r\n"])
def test_inspect_stdin(
    token: str, padding: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(token + padding))

    assert main(ARGS) == 0
    captured = capsys.readouterr()
    assert "status: valid" in captured.out
    assert token not in captured.out
    assert captured.err == ""


def test_inspect_stdin_limit(
    token: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    at_limit = token.rjust(16_384)
    monkeypatch.setattr(sys, "stdin", io.StringIO(at_limit))
    assert main([*ARGS, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "valid"

    stream = io.StringIO(at_limit + "\nextra")
    monkeypatch.setattr(sys, "stdin", stream)
    assert main([*ARGS, "--json"]) == 1
    assert stream.tell() == 16_385
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "16384" in json.loads(captured.err)["error"]
    assert token not in captured.err


@pytest.mark.parametrize("value", ["", " \t\n", "one two", "one\ntwo", "one\ttwo"])
@pytest.mark.parametrize("as_json", [False, True])
def test_inspect_invalid_stdin(
    secret: str,
    value: str,
    as_json: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(value))

    assert main([*ARGS, "--json"] if as_json else ARGS) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    error = json.loads(captured.err)["error"] if as_json else captured.err
    assert "stdin" in error
    assert "one" not in error
    assert secret not in error


def test_inspect_unreadable_stdin(
    secret: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stream = io.StringIO()
    stream.close()
    monkeypatch.setattr(sys, "stdin", stream)

    assert main([*ARGS, "--json"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "stdin" in json.loads(captured.err)["error"]
    assert secret not in captured.err
