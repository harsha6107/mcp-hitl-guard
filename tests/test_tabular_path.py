"""Tests for SafeTabularView.from_path()."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_hitl_guard.tabular import SafeTabularView


def test_from_path_reads_csv_and_utf8_bom(tmp_path: Path) -> None:
    csv_file = tmp_path / "orders.csv"
    csv_file.write_bytes("\ufeffid,name,amount\n1,Alice,10.00\n2,=SUM(A1),20.00\n".encode())

    view = SafeTabularView.from_path(csv_file)
    assert view.columns == ("id", "name", "amount")
    result = view.search("Alice")
    assert len(result.rows) == 1
    assert result.rows[0] == {"id": "1", "name": "Alice", "amount": "10.00"}

    formula_row = view.search("SUM")
    assert formula_row.rows[0]["name"] == "'=SUM(A1)"


def test_from_path_reads_tsv_with_allowed_columns(tmp_path: Path) -> None:
    tsv_file = tmp_path / "users.tsv"
    tsv_file.write_text("id\tname\tsecret\n1\tBob\ttoken123\n", encoding="utf-8")

    view = SafeTabularView.from_path(tsv_file, delimiter="\t", allowed_columns=("id", "name"))
    assert view.columns == ("id", "name")
    assert view.search("Bob").rows == ({"id": "1", "name": "Bob"},)


def test_from_path_exact_max_bytes_boundary_and_oversized_rejection(tmp_path: Path) -> None:
    payload = b"id,name\n1,Ada\n"
    csv_file = tmp_path / "exact.csv"
    csv_file.write_bytes(payload)

    view = SafeTabularView.from_path(csv_file, max_bytes=len(payload))
    assert view.search("Ada").rows == ({"id": "1", "name": "Ada"},)

    with pytest.raises(ValueError, match="max_bytes"):
        SafeTabularView.from_path(csv_file, max_bytes=len(payload) - 1)


def test_from_path_rejects_non_positive_max_bytes(tmp_path: Path) -> None:
    csv_file = tmp_path / "data.csv"
    csv_file.write_text("a,b\n1,2\n", encoding="utf-8")

    for bad in (0, -5):
        with pytest.raises(ValueError, match="max_bytes must be >= 1"):
            SafeTabularView.from_path(csv_file, max_bytes=bad)


def test_from_path_rejects_missing_path(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.csv"
    with pytest.raises(FileNotFoundError):
        SafeTabularView.from_path(missing)


def test_from_path_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="regular file"):
        SafeTabularView.from_path(tmp_path)


def test_from_path_rejects_invalid_utf8(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.csv"
    bad_file.write_bytes(b"id,name\n1,\xff\xfe\n")

    with pytest.raises(ValueError, match="valid UTF-8"):
        SafeTabularView.from_path(bad_file)
