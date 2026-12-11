import json
from typing import Any

import pytest

from mcp_hitl_guard import SafeJsonlView


def test_projection_sanitization_and_result_limits() -> None:
    source = "\n".join(
        json.dumps(row)
        for row in [
            {"name": "=1+1\x00", "hidden": "private", "number": 0},
            {"name": "+second", "number": False},
            {"name": "third", "number": None},
        ]
    )
    view = SafeJsonlView(source, allowed_fields=["name", "number"])
    result = view.search("", limit=1)
    assert result.columns == ("name", "number")
    assert result.rows == ({"name": "'=1+1", "number": "0"},)
    assert result.truncated is True
    assert result.total_scanned == 3
    assert view.search("private").rows == ()
    assert view.search("second").rows == ({"name": "'+second", "number": "false"},)
    assert view.skipped_lines == 0
    assert "hidden" not in view.format_json("")


def test_oversized_logical_line_is_skipped_once_and_parsing_recovers() -> None:
    source = "x" * 1000 + '\n{"name":"ok"}\n'
    view = SafeJsonlView(source, allowed_fields=["name"], max_line_chars=13)
    assert view.search("").rows == ({"name": "ok"},)
    assert view.skipped_lines == 1
    assert view.lines_read == 2


def test_exact_line_length_and_crlf_are_accepted() -> None:
    line = '{"name":"ok"}'
    for ending in ("", "\n", "\r\n"):
        view = SafeJsonlView(line + ending, allowed_fields=["name"], max_line_chars=len(line))
        assert view.search("").rows == ({"name": "ok"},)
        assert view.skipped_lines == 0


def test_length_and_depth_rejections_happen_before_json_decoding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decoded: list[str] = []
    original = json.loads

    def recording_decoder(text: str, **kwargs: Any) -> Any:
        decoded.append(text)
        return original(text, **kwargs)

    monkeypatch.setattr("mcp_hitl_guard.jsonl.json.loads", recording_decoder)
    valid = '{"name":"ok"}'
    source = "x" * 100 + '\n{"name":{"nested":{"too":"deep"}}}\n' + valid
    view = SafeJsonlView(source, allowed_fields=["name"], max_line_chars=64, max_depth=2)
    assert view.skipped_lines == 2
    assert decoded == [valid]


def test_line_count_includes_rejected_lines_and_stops_before_extra_records() -> None:
    view = SafeJsonlView(
        'invalid\n{"name":"kept"}\n{"name":"not read"}', allowed_fields=["name"], max_lines=2
    )
    assert view.lines_read == 2
    assert view.skipped_lines == 1
    assert view.input_truncated is True
    assert view.search("").rows == ({"name": "kept"},)


def test_depth_bound_ignores_brackets_and_escapes_inside_strings() -> None:
    source = "\n".join(
        [
            '{"name":{"nested":{"too":"deep"}}}',
            json.dumps({"name": 'literal [{ braces }], quote " and slash \\'}),
            '{"name":{"accepted":true}}',
        ]
    )
    view = SafeJsonlView(source, allowed_fields=["name"], max_depth=2)
    assert view.skipped_lines == 1
    assert len(view.search("").rows) == 2
    assert view.search("").rows[1] == {"name": '{"accepted": true}'}


def test_malformed_and_non_object_lines_are_counted_without_content_echo(
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = "\n".join(["sensitive invalid content", "", "[1]", '{"name":NaN}', '{"name":"ok"}'])
    view = SafeJsonlView(source, allowed_fields=["name"])
    assert view.skipped_lines == 4
    assert view.search("").rows == ({"name": "ok"},)
    assert capsys.readouterr() == ("", "")


def test_cells_are_bounded_and_missing_fields_stay_in_schema() -> None:
    view = SafeJsonlView(
        '{"name":"abcdefghijk"}', allowed_fields=["name", "missing"], max_cell_chars=8
    )
    assert view.search("").rows == ({"name": "abcdefg…", "missing": ""},)


@pytest.mark.parametrize("fields", [[], [""], [" "], ["a", "a"], ["a\x00", "a"]])
def test_invalid_projection(fields: list[str]) -> None:
    with pytest.raises(ValueError, match="allowed_fields"):
        SafeJsonlView("", allowed_fields=fields)


@pytest.mark.parametrize(
    "limits", [{"max_lines": 0}, {"max_line_chars": 0}, {"max_depth": 0}, {"max_cell_chars": 7}]
)
def test_invalid_limits(limits: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        SafeJsonlView("", allowed_fields=["name"], **limits)
