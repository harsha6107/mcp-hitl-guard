import io
import json
import os
import struct
import sys
import zipfile
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path

import pytest
from openpyxl import Workbook

from mcp_hitl_guard.contrib import SafeXlsxView

Rows = Sequence[Sequence[object]]


def make_workbook(sheets: Mapping[str, Rows]) -> bytes:
    workbook = Workbook()
    assert workbook.active is not None
    workbook.remove(workbook.active)
    for title, rows in sheets.items():
        sheet = workbook.create_sheet(title)
        for row in rows:
            sheet.append(list(row))
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def repackage(data: bytes, *, add: Mapping[str, bytes] | None = None) -> bytes:
    """Copy an XLSX package, optionally adding or replacing parts."""
    replacements = dict(add or {})
    buffer = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as source, zipfile.ZipFile(buffer, "w") as target:
        for info in source.infolist():
            target.writestr(info.filename, replacements.pop(info.filename, source.read(info)))
        for name, content in replacements.items():
            target.writestr(name, content)
    return buffer.getvalue()


def spoof_uncompressed_size(data: bytes, *, part: str, declared_size: int) -> bytes:
    """Patch the local and central ZIP size fields while retaining compressed data."""
    marker = part.encode()
    result = bytearray(data)
    cursor = 0
    patched = 0
    while True:
        offset = data.find(marker, cursor)
        if offset < 0:
            break
        cursor = offset + len(marker)
        for signature, size_offset in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
            header = data.rfind(signature, 0, offset)
            if header >= 0 and offset - header < 256:
                result[header + size_offset : header + size_offset + 4] = struct.pack(
                    "<I", declared_size
                )
                patched += 1
    if patched != 2:
        raise AssertionError(f"expected two headers for {part}, patched {patched}")
    return bytes(result)


def sample() -> bytes:
    return make_workbook(
        {
            "Orders": [
                ["sku", "description", "unit_price", "internal_note"],
                ["A-1", "steel bearing", 12.5, "hidden"],
                ["B-2", "@SUM(1+1)", 3, "hidden"],
                ["C-3", "=1+1", 4, "hidden"],
            ],
            "Dates": [["sku", "due"], ["A-1", date(2026, 1, 2)]],
        }
    )


def test_search_projects_columns_and_sanitizes_cells() -> None:
    view = SafeXlsxView(sample(), allowed_columns=("sku", "description", "unit_price"))
    assert view.sheet_names == ("Orders", "Dates")
    assert view.sheet_name == "Orders"
    assert view.columns == ("sku", "description", "unit_price")
    result = view.search("bearing")
    assert result.rows == ({"sku": "A-1", "description": "steel bearing", "unit_price": "12.5"},)
    assert result.total_scanned == 3
    # Formula-style text is neutralized; a real formula has no cached value
    # under data_only=True and is never evaluated.
    rows = view.search("").rows
    assert rows[1]["description"] == "'@SUM(1+1)"
    assert rows[2]["description"] == ""


def test_sheet_selection_and_date_cells() -> None:
    view = SafeXlsxView(sample(), sheet_name="Dates")
    assert view.search("a-1").rows == ({"sku": "A-1", "due": "2026-01-02"},)
    with pytest.raises(ValueError, match="sheet_name"):
        SafeXlsxView(sample(), sheet_name="Missing")


def test_sheet_row_column_and_cell_caps() -> None:
    with pytest.raises(ValueError, match="max_sheets"):
        SafeXlsxView(sample(), max_sheets=1)
    with pytest.raises(ValueError, match="max_columns"):
        SafeXlsxView(sample(), max_columns=3)
    with pytest.raises(ValueError, match="max_file_bytes"):
        SafeXlsxView(sample(), max_file_bytes=10)
    with pytest.raises(ValueError, match="max_uncompressed_bytes"):
        SafeXlsxView(sample(), max_uncompressed_bytes=10)
    with pytest.raises(ValueError, match="max_entries"):
        SafeXlsxView(sample(), max_entries=1)

    bounded = SafeXlsxView(
        make_workbook({"S": [["name"], ["x" * 50], ["second"], ["third"]]}),
        max_rows_scanned=2,
        max_cell_chars=8,
    )
    result = bounded.search("")
    assert result.total_scanned == 2
    assert result.rows[0]["name"] == "x" * 7 + "…"
    assert bounded.search("", limit=1).truncated is True
    with pytest.raises(ValueError, match="limit"):
        bounded.search("", limit=101)


def test_macros_and_external_links_are_refused() -> None:
    with pytest.raises(ValueError, match="macros"):
        SafeXlsxView(repackage(sample(), add={"xl/vbaProject.bin": b"not a real macro"}))
    with pytest.raises(ValueError, match="external links"):
        SafeXlsxView(repackage(sample(), add={"xl/externalLinks/externalLink1.xml": b"<x/>"}))
    external_rel = (
        b'<?xml version="1.0"?><Relationships>'
        b'<Relationship Id="rId9" Type="urn:example" '
        b'Target="https://example.invalid/book.xlsx" TargetMode="External"/>'
        b"</Relationships>"
    )
    with pytest.raises(ValueError, match="external links"):
        SafeXlsxView(repackage(sample(), add={"xl/_rels/workbook.xml.rels": external_rel}))


def test_actual_decompressed_size_is_bounded_even_when_zipinfo_lies() -> None:
    payload = b"A" * 4096
    data = repackage(sample(), add={"xl/worksheets/large.xml": payload})
    spoofed = spoof_uncompressed_size(data, part="xl/worksheets/large.xml", declared_size=1)
    with pytest.raises(ValueError, match="max_uncompressed_bytes"):
        SafeXlsxView(spoofed, max_uncompressed_bytes=1024)


def test_from_path_checks_regular_files_and_bounds_reads(tmp_path: Path) -> None:
    path = tmp_path / "sample.xlsx"
    path.write_bytes(sample())
    view = SafeXlsxView.from_path(path)
    assert view.search("bearing").rows[0]["sku"] == "A-1"
    with pytest.raises(ValueError, match="max_file_bytes"):
        SafeXlsxView.from_path(path, max_file_bytes=10)
    directory = tmp_path / "directory"
    directory.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        SafeXlsxView.from_path(directory)
    if os.name != "nt":
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="regular file"):
            SafeXlsxView.from_path(fifo)


def test_malformed_and_ambiguous_workbooks_are_refused() -> None:
    with pytest.raises(ValueError, match="not a valid XLSX"):
        SafeXlsxView(b"this is not a zip package")
    with pytest.raises(ValueError, match="duplicate column"):
        SafeXlsxView(make_workbook({"S": [["sku", "sku"], ["A-1", "B-2"]]}))
    with pytest.raises(ValueError, match="allowed_columns"):
        SafeXlsxView(sample(), allowed_columns=("missing",))


def test_missing_openpyxl_explains_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    data = sample()
    monkeypatch.setitem(sys.modules, "openpyxl", None)
    with pytest.raises(ImportError, match=r"mcp-hitl-guard\[xlsx\]"):
        SafeXlsxView(data)


def test_formatters_match_csv_and_keep_untrusted_cells_bounded() -> None:
    from mcp_hitl_guard import SafeTabularView

    data = [["na|me", "hidden"], ["`code`|x\ny", "secret"], ["@two", "secret"]]
    view = SafeXlsxView(make_workbook({"S": data}), allowed_columns=["na|me"])
    csv = SafeTabularView(
        'na|me,hidden\n"`code`|x\ny",secret\n@two,secret\n', allowed_columns=["na|me"]
    )
    assert view.format_markdown(limit=1) == csv.format_markdown(limit=1)
    assert view.format_markdown(limit=1).splitlines() == [
        r"| na\|me |",
        "| --- |",
        r"| \`code\`\|x y |",
    ]
    assert view.format_json("", limit=1) == csv.format_json("", limit=1)
    assert json.loads(view.format_json("", limit=1)) == {
        "columns": ["na|me"],
        "rows": [{"na|me": "`code`|x\ny"}],
        "total_scanned": 2,
        "truncated": True,
    }
    assert view.format_json("@two") == csv.format_json("@two")
    assert json.loads(view.format_json("@two"))["rows"] == [{"na|me": "'@two"}]
    assert view.format_markdown("absent") == csv.format_markdown("absent")


@pytest.mark.parametrize("limit", [0, 101])
def test_formatters_validate_search_limit(limit: int) -> None:
    view = SafeXlsxView(sample())
    with pytest.raises(ValueError, match="limit"):
        view.format_json("", limit=limit)
    with pytest.raises(ValueError, match="limit"):
        view.format_markdown("", limit=limit)
