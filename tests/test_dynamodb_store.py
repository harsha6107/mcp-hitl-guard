
from __future__ import annotations

import importlib
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_hitl_guard.contrib.dynamodb import DynamoDBReplayStore
from mcp_hitl_guard.tokens import ReplayStore


class ConditionalCheckFailed(Exception):
    def __init__(self) -> None:
        self.response = {
            "Error": {"Code": "ConditionalCheckFailedException"}
        }


class FakeDynamoDBTable:
    """In-memory fake supporting conditional PutItem behavior."""

    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.calls: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.fail = False

    def put_item(
        self,
        *,
        Item: dict[str, Any],
        ConditionExpression: str,
    ) -> object:
        self.calls.append(
            {
                "Item": Item,
                "ConditionExpression": ConditionExpression,
            }
        )

        if self.fail:
            raise OSError("DynamoDB unavailable")

        with self.lock:
            nonce = str(Item["nonce"])

            if nonce in self.items:
                raise ConditionalCheckFailed()

            self.items[nonce] = Item.copy()

        return {}


def test_dynamodb_store_satisfies_protocol_and_rejects_replay() -> None:
    table = FakeDynamoDBTable()
    store: ReplayStore = DynamoDBReplayStore(table)

    assert store.mark_used("nonce-1", 1300.0) is True
    assert store.mark_used("nonce-1", 1300.0) is False
    assert store.mark_used("nonce-2", 1300.0) is True


def test_dynamodb_store_uses_conditional_put_item() -> None:
    table = FakeDynamoDBTable()
    store = DynamoDBReplayStore(table)

    assert store.mark_used("nonce-1", 1300.0) is True

    assert table.calls == [
        {
            "Item": {"nonce": "nonce-1", "expires_at": 1300},
            "ConditionExpression": "attribute_not_exists(nonce)",
        }
    ]


def test_dynamodb_store_rounds_ttl_up_to_whole_seconds() -> None:
    table = FakeDynamoDBTable()
    store = DynamoDBReplayStore(table)

    assert store.mark_used("nonce-1", 1300.2) is True
    assert table.items["nonce-1"]["expires_at"] == 1301
    assert isinstance(table.items["nonce-1"]["expires_at"], int)


def test_dynamodb_store_supports_custom_ttl_attribute() -> None:
    table = FakeDynamoDBTable()
    store = DynamoDBReplayStore(table, ttl_attribute_name="expiry")

    assert store.mark_used("nonce-1", 1300.2) is True
    assert table.items["nonce-1"] == {
        "nonce": "nonce-1",
        "expiry": 1301,
    }


@pytest.mark.parametrize("ttl_attribute", ["", " ", "nonce"])
def test_dynamodb_store_rejects_invalid_ttl_attribute(
    ttl_attribute: str,
) -> None:
    with pytest.raises(ValueError, match="ttl_attribute_name"):
        DynamoDBReplayStore(
            FakeDynamoDBTable(),
            ttl_attribute_name=ttl_attribute,
        )


def test_dynamodb_store_rejects_empty_nonce() -> None:
    store = DynamoDBReplayStore(FakeDynamoDBTable())

    with pytest.raises(ValueError, match="nonce"):
        store.mark_used(" ", 1300.0)


def test_dynamodb_store_propagates_backend_errors() -> None:
    table = FakeDynamoDBTable()
    table.fail = True
    store = DynamoDBReplayStore(table)

    with pytest.raises(OSError, match="DynamoDB unavailable"):
        store.mark_used("nonce-1", 1300.0)


def test_dynamodb_store_rejects_cross_worker_replay() -> None:
    shared_table = FakeDynamoDBTable()

    worker_a = DynamoDBReplayStore(shared_table)
    worker_b = DynamoDBReplayStore(shared_table)

    assert worker_a.mark_used("shared-nonce", 1300.0) is True
    assert worker_b.mark_used("shared-nonce", 1300.0) is False


def test_dynamodb_store_from_table_builds_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    table = FakeDynamoDBTable()
    captured: dict[str, Any] = {}

    class FakeResource:
        def Table(self, name: str) -> FakeDynamoDBTable:
            captured["table_name"] = name
            return table

    def resource(service: str, **kwargs: Any) -> FakeResource:
        captured["service"] = service
        captured["kwargs"] = kwargs
        return FakeResource()

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: SimpleNamespace(resource=resource),
    )

    store = DynamoDBReplayStore.from_table(
        "replay-table",
        ttl_attribute_name="expiry",
        region_name="ap-south-1",
    )

    assert captured == {
        "service": "dynamodb",
        "table_name": "replay-table",
        "kwargs": {"region_name": "ap-south-1"},
    }
    assert store.mark_used("nonce-1", 1300.0) is True


def test_dynamodb_store_missing_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing(name: str) -> Any:
        raise ModuleNotFoundError(name)

    monkeypatch.setattr(importlib, "import_module", missing)

    with pytest.raises(ImportError, match=r"mcp-hitl-guard\[aws\]"):
        DynamoDBReplayStore.from_table("replay-table")
