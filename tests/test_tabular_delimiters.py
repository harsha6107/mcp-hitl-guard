import pytest

from mcp_hitl_guard import SafeTabularView


@pytest.mark.parametrize("delimiter", ["\t", ";", "|"])
def test_custom_delimiters_preserve_sanitization_and_projection(delimiter: str) -> None:
    source = (
        f"name{delimiter}hidden\n"
        f"=1+1\x00bad{delimiter}secret\n"
        f'"left{delimiter}right"{delimiter}secret\n'
        f"not scanned{delimiter}secret\n"
    )
    view = SafeTabularView(
        source, delimiter=delimiter, allowed_columns=["name"], max_rows_scanned=2
    )
    result = view.search("")
    assert result.columns == ("name",)
    assert result.rows == ({"name": "'=1+1bad"}, {"name": f"left{delimiter}right"})
    assert result.total_scanned == 2


@pytest.mark.parametrize("delimiter", ["", "::", '"', "'", "\n", "\r"])
def test_invalid_delimiters_raise_value_error(delimiter: str) -> None:
    with pytest.raises(ValueError, match="delimiter"):
        SafeTabularView("name\nvalue\n", delimiter=delimiter)


def test_from_tsv_forwards_projection_and_bounds() -> None:
    view = SafeTabularView.from_tsv(
        "name\thidden\n=123456789\tsecret\nsecond\tsecret\n",
        allowed_columns=["name"],
        max_rows_scanned=1,
        max_cell_chars=8,
    )
    assert view.search("").rows == ({"name": "'=12345…"},)
    assert view.search("").total_scanned == 1
