from pathlib import Path

import pytest

from mcp_hitl_guard import SafeTabularView


def test_from_bytes_strips_bom_before_header_projection() -> None:
    data = "name,hidden\nZoë,secret\n".encode("utf-8-sig")
    view = SafeTabularView.from_bytes(data, max_bytes=len(data), allowed_columns=["name"])
    assert view.columns == ("name",)
    assert view.search("").rows == ({"name": "Zoë"},)


def test_from_bytes_rejects_oversized_input_before_decoding() -> None:
    with pytest.raises(ValueError, match="exceeds max_bytes"):
        SafeTabularView.from_bytes(b"name\n\xff", max_bytes=5)


def test_from_bytes_requires_positive_limit() -> None:
    with pytest.raises(ValueError, match="max_bytes must be >= 1"):
        SafeTabularView.from_bytes(b"", max_bytes=0)


def test_from_bytes_rejects_invalid_utf8_without_exposing_data() -> None:
    with pytest.raises(ValueError) as exc:
        SafeTabularView.from_bytes(b"name\nsecret\xff")
    assert str(exc.value) == "Tabular input must be valid UTF-8."


def test_from_bytes_sanitizes_formulas_and_respects_bounds() -> None:
    view = SafeTabularView.from_bytes(
        b"name\thidden\n=123456789\tsecret\nsecond\tsecret\n",
        delimiter="\t",
        allowed_columns=["name"],
        max_rows_scanned=1,
        max_cell_chars=8,
    )
    assert view.search("").rows == ({"name": "'=12345…"},)


def test_from_tsv_bytes_strips_bom_projects_and_sanitizes() -> None:
    data = "name\thidden\n=1+1\tsecret\n".encode("utf-8-sig")
    view = SafeTabularView.from_tsv_bytes(data, allowed_columns=["name"])
    assert view.columns == ("name",)
    assert view.search("").rows == ({"name": "'=1+1"},)


def test_from_tsv_bytes_exact_max_bytes_boundary() -> None:
    data = b"name\nAda\n"
    view = SafeTabularView.from_tsv_bytes(data, max_bytes=len(data))
    assert view.search("Ada").rows == ({"name": "Ada"},)
    with pytest.raises(ValueError, match="exceeds max_bytes"):
        SafeTabularView.from_tsv_bytes(data, max_bytes=len(data) - 1)


def test_from_tsv_bytes_respects_row_and_cell_bounds() -> None:
    view = SafeTabularView.from_tsv_bytes(
        b"name\n=123456789\nsecond\n",
        max_rows_scanned=1,
        max_cell_chars=8,
    )
    assert view.search("").rows == ({"name": "'=12345…"},)


def test_from_tsv_path_strips_bom_projects_and_sanitizes(tmp_path: Path) -> None:
    tsv_file = tmp_path / "users.tsv"
    tsv_file.write_bytes("name\thidden\n@SUM(1+1)\tsecret\n".encode("utf-8-sig"))
    view = SafeTabularView.from_tsv_path(tsv_file, allowed_columns=["name"])
    assert view.columns == ("name",)
    assert view.search("").rows == ({"name": "'@SUM(1+1)"},)


def test_from_tsv_path_exact_max_bytes_boundary(tmp_path: Path) -> None:
    payload = b"name\tage\nAda\t36\n"
    tsv_file = tmp_path / "exact.tsv"
    tsv_file.write_bytes(payload)
    view = SafeTabularView.from_tsv_path(tsv_file, max_bytes=len(payload))
    assert view.search("Ada").rows == ({"name": "Ada", "age": "36"},)
    with pytest.raises(ValueError, match="exceeds max_bytes"):
        SafeTabularView.from_tsv_path(tsv_file, max_bytes=len(payload) - 1)


def test_from_tsv_path_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="regular file"):
        SafeTabularView.from_tsv_path(tmp_path)
