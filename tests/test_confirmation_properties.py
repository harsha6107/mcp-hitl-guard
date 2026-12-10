from __future__ import annotations

import base64
import string
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_hitl_guard import (
    InvalidSignatureError,
    SignedConfirmationManager,
    canonical_args_digest,
)

TEXT = st.text(alphabet=st.characters(exclude_categories=["Cs"]), max_size=24)
JSON_VALUES = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | TEXT,
    lambda children: st.lists(children, max_size=4) | st.dictionaries(TEXT, children, max_size=4),
    max_leaves=12,
)
ARGUMENTS = st.dictionaries(TEXT, JSON_VALUES, max_size=6)
IDENTIFIERS = st.text(alphabet=string.ascii_letters + string.digits + "_-", min_size=1, max_size=24)
DETERMINISTIC = settings(derandomize=True, max_examples=100, deadline=None)


def _reverse_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _reverse_keys(child) for key, child in reversed(list(value.items()))}
    if isinstance(value, list):
        return [_reverse_keys(child) for child in value]
    return value


def _manager() -> SignedConfirmationManager:
    return SignedConfirmationManager(
        "public-test-only-property-signing-key", clock=lambda: 1_700_000_000.0
    )


@DETERMINISTIC
@given(arguments=ARGUMENTS)
def test_digest_is_independent_of_nested_key_order(arguments: dict[str, Any]) -> None:
    assert canonical_args_digest(arguments) == canonical_args_digest(_reverse_keys(arguments))


@DETERMINISTIC
@given(arguments=st.dictionaries(TEXT, JSON_VALUES, min_size=1, max_size=6))
def test_changing_a_value_changes_the_digest(arguments: dict[str, Any]) -> None:
    changed = dict(arguments)
    key = next(iter(changed))
    # Wrapping a finite JSON value in a list always changes that value.
    changed[key] = [changed[key]]
    assert canonical_args_digest(arguments) != canonical_args_digest(changed)


@DETERMINISTIC
@given(arguments=ARGUMENTS, tool=IDENTIFIERS, workspace=IDENTIFIERS, actor=IDENTIFIERS)
def test_issued_tokens_verify_with_reordered_arguments(
    arguments: dict[str, Any], tool: str, workspace: str, actor: str
) -> None:
    manager = _manager()
    challenge = manager.issue(
        tool_name=tool, arguments=arguments, workspace_id=workspace, actor_id=actor
    )
    verified = manager.verify_and_redeem(
        challenge.token,
        tool_name=tool,
        arguments=_reverse_keys(arguments),
        workspace_id=workspace,
        actor_id=actor,
    )
    assert (verified.tool_name, verified.workspace_id, verified.actor_id) == (
        tool,
        workspace,
        actor,
    )
    assert verified.args_sha256 == challenge.args_sha256 == canonical_args_digest(arguments)
    assert (verified.nonce, verified.issued_at, verified.expires_at) == (
        challenge.nonce,
        challenge.issued_at,
        challenge.expires_at,
    )


@DETERMINISTIC
@given(arguments=ARGUMENTS, bit=st.integers(min_value=0, max_value=255))
def test_single_bit_signature_tampering_is_rejected(arguments: dict[str, Any], bit: int) -> None:
    manager = _manager()
    challenge = manager.issue(
        tool_name="example", arguments=arguments, workspace_id="workspace", actor_id="actor"
    )
    version, payload, signature = challenge.token.split(".")
    raw_signature = bytearray(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
    raw_signature[bit // 8] ^= 1 << (bit % 8)
    altered = base64.urlsafe_b64encode(raw_signature).rstrip(b"=").decode("ascii")
    with pytest.raises(InvalidSignatureError):
        manager.verify_and_redeem(
            f"{version}.{payload}.{altered}",
            tool_name="example",
            arguments=arguments,
            workspace_id="workspace",
            actor_id="actor",
        )
