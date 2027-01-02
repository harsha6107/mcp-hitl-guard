
"""Optional DynamoDB-backed conditional PutItem replay store."""

from __future__ import annotations

import importlib
import math
from typing import Any, Protocol, cast


class DynamoDBTable(Protocol):
    """Minimal DynamoDB Table interface required by the replay store."""

    def put_item(
        self,
        *,
        Item: dict[str, Any],
        ConditionExpression: str,
    ) -> object:
        """Insert an item only when its nonce does not already exist."""


class DynamoDBReplayStore:
    """Shared single-use nonce replay store backed by DynamoDB."""

    def __init__(
        self,
        table: DynamoDBTable,
        *,
        ttl_attribute_name: str = "expires_at",
    ) -> None:
        if not ttl_attribute_name or not ttl_attribute_name.strip():
            raise ValueError("ttl_attribute_name must be non-empty.")
        if ttl_attribute_name == "nonce":
            raise ValueError("ttl_attribute_name cannot be 'nonce'.")

        self._table = table
        self._ttl_attribute_name = ttl_attribute_name

    @classmethod
    def from_table(
        cls,
        table_name: str,
        *,
        ttl_attribute_name: str = "expires_at",
        **resource_kwargs: Any,
    ) -> DynamoDBReplayStore:
        """Create a store using the optional boto3 dependency."""
        try:
            boto3 = importlib.import_module("boto3")
        except ModuleNotFoundError as exc:
            raise ImportError(
                "DynamoDBReplayStore.from_table requires "
                "`pip install 'mcp-hitl-guard[aws]'`."
            ) from exc

        table = boto3.resource("dynamodb", **resource_kwargs).Table(table_name)
        return cls(
            cast(DynamoDBTable, table),
            ttl_attribute_name=ttl_attribute_name,
        )

    def mark_used(self, nonce: str, expires_at: float) -> bool:
        """Atomically record a nonce, returning False if it has already been used."""
        if not nonce or not nonce.strip():
            raise ValueError("nonce must be non-empty.")

        item = {
            "nonce": nonce,
            self._ttl_attribute_name: math.ceil(expires_at),
        }

        try:
            self._table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(nonce)",
            )
        except Exception as exc:
            response = getattr(exc, "response", None)
            if (
                isinstance(response, dict)
                and isinstance(response.get("Error"), dict)
                and response["Error"].get("Code") == "ConditionalCheckFailedException"
            ):
                return False
            raise

        return True
