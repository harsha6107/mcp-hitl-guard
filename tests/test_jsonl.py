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


def test_markdown_preview_limits_accepted_records_and_preserves_search() -> None:
    view = SafeJsonlView(
        'invalid\n{"name":"first","hidden":"private"}\n{"name":"second"}',
        allowed_fields=["name", "missing"],
    )
    header = ["| name | missing |", "| --- | --- |"]
    assert view.format_markdown(limit=1).splitlines() == [*header, "| first |  |"]
    assert view.format_markdown("second").splitlines() == [*header, "| second |  |"]
    with pytest.raises(ValueError, match="limit"):
        view.format_markdown(limit=101)


def test_markdown_preview_escapes_headers_and_bounded_cells() -> None:
    field = "a|b\nc"
    view = SafeJsonlView(
        json.dumps({field: "a\\|b\r\nc", "note": "abcdef|more"}),
        allowed_fields=[field, "note"],
        max_cell_chars=8,
    )
    assert view.format_markdown().splitlines() == [
        r"| a\|b c | note |",
        "| --- | --- |",
        r"| a\\\|b c | abcdef\|… |",
    ]


def test_from_bytes_strips_bom_and_forwards_limits() -> None:
    payload = '\ufeff{"name":"=ok","nested":{"a":{"b":1}}}\n{"name":"second"}\n'.encode()
    view = SafeJsonlView.from_bytes(
        payload,
        allowed_fields=["name"],
        max_bytes=len(payload),
        max_lines=1,
        max_line_chars=64,
        max_depth=4,
        max_cell_chars=8,
    )
    assert view.search("").rows == ({"name": "'=ok"},)
    assert view.skipped_lines == 0
    assert view.lines_read == 1
    assert view.input_truncated is True


def test_from_bytes_rejects_invalid_max_bytes_and_oversized_before_decoding() -> None:
    with pytest.raises(ValueError, match="max_bytes must be >= 1"):
        SafeJsonlView.from_bytes(b"", allowed_fields=["name"], max_bytes=0)

    oversized_bad_utf8 = b'{"name":"ok"}' + b"\xff"
    with pytest.raises(ValueError, match=r"^JSONL input exceeds max_bytes\.$"):
        SafeJsonlView.from_bytes(
            oversized_bad_utf8,
            allowed_fields=["name"],
            max_bytes=len(oversized_bad_utf8) - 1,
        )


def test_from_bytes_rejects_invalid_utf8_without_leaking_bytes() -> None:
    secret = b"secret-token-\xff\xfe"
    with pytest.raises(ValueError, match=r"^JSONL input must be valid UTF-8\.$") as exc_info:
        SafeJsonlView.from_bytes(secret, allowed_fields=["name"])
    assert "secret-token" not in str(exc_info.value)


def test_from_path_reads_valid_file_with_bom(tmp_path: Any) -> None:
    path = tmp_path / "sample.jsonl"
    path.write_bytes(b'\xef\xbb\xbf{"name":"ok"}\n{"name":"second"}\n')
    view = SafeJsonlView.from_path(path, allowed_fields=["name"])
    assert view.search("").rows == ({"name": "ok"}, {"name": "second"})
    assert view.skipped_lines == 0


def test_from_path_rejects_oversized_file_without_reading_it_all(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "big.jsonl"
    path.write_bytes(b"x" * 200)
    read_calls: list[int] = []

    original = __import__("mcp_hitl_guard.jsonl", fromlist=["os"]).os.fdopen

    def tracking_fdopen(fd: int, *args: Any, **kwargs: Any) -> Any:
        fp = original(fd, *args, **kwargs)
        real_read = fp.read

        def read(size: int = -1) -> bytes:
            read_calls.append(size)
            return bytes(real_read(size))

        fp.read = read
        return fp

    monkeypatch.setattr("mcp_hitl_guard.jsonl.os.fdopen", tracking_fdopen)
    with pytest.raises(ValueError, match=r"^JSONL input exceeds max_bytes\.$"):
        SafeJsonlView.from_path(path, allowed_fields=["name"], max_bytes=10)
    assert read_calls == []


def test_from_path_rejects_invalid_utf8(tmp_path: Any) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_bytes(b'{"name":"ok"}\n\xff\xfe')
    with pytest.raises(ValueError, match=r"^JSONL input must be valid UTF-8\.$"):
        SafeJsonlView.from_path(path, allowed_fields=["name"])


def test_from_path_rejects_invalid_max_bytes_and_missing_path(tmp_path: Any) -> None:
    with pytest.raises(ValueError, match=r"^max_bytes must be >= 1$"):
        SafeJsonlView.from_path(tmp_path / "nope.jsonl", allowed_fields=["name"], max_bytes=0)
    with pytest.raises(FileNotFoundError):
        SafeJsonlView.from_path(tmp_path / "nope.jsonl", allowed_fields=["name"])


def test_from_path_rejects_directory(tmp_path: Any) -> None:
    with pytest.raises(ValueError, match=r"^JSONL path must be a regular file\.$"):
        SafeJsonlView.from_path(tmp_path, allowed_fields=["name"])


@pytest.mark.skipif(__import__("os").name != "posix", reason="needs POSIX FIFOs")
def test_from_path_rejects_fifo_without_hanging(tmp_path: Any) -> None:
    import os

    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match=r"^JSONL path must be a regular file\.$"):
        SafeJsonlView.from_path(fifo, allowed_fields=["name"])
