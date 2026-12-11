"""Bounded, allowlisted JSON Lines attachment search."""

from __future__ import annotations

import io
import json
from collections.abc import Sequence
from typing import NoReturn

from mcp_hitl_guard.tabular import SafeTabularView, sanitize_cell


def _within_depth(text: str, limit: int) -> bool:
    depth = 0
    quoted = False
    escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > limit:
                return False
        elif char in "]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not quoted


def _reject_constant(value: str) -> NoReturn:
    raise ValueError("Non-finite JSON constant")


class SafeJsonlView(SafeTabularView):
    """Search projected JSON object fields with bounded parsing and sanitized cells.

    All physical input lines, including blank or rejected lines, consume max_lines.
    Depth includes the root object. Limits apply to parsing/retained data, not the
    size of the already-supplied string or the host's upload/request limits.
    """

    def __init__(
        self,
        jsonl_text: str,
        *,
        allowed_fields: Sequence[str],
        max_lines: int = 25_000,
        max_line_chars: int = 16_384,
        max_depth: int = 8,
        max_cell_chars: int = 200,
    ) -> None:
        if max_lines < 1 or max_line_chars < 1 or max_depth < 1:
            raise ValueError("max_lines, max_line_chars and max_depth must be >= 1")
        if max_cell_chars < 8:
            raise ValueError("max_cell_chars must be >= 8")
        fields = tuple(allowed_fields)
        columns = tuple(sanitize_cell(field, max_cell_chars=64) for field in fields)
        if not fields or any(not field.strip() for field in fields) or any(not c for c in columns):
            raise ValueError("allowed_fields must contain non-blank field names")
        if len(set(columns)) != len(columns):
            raise ValueError("allowed_fields must have distinct sanitized names")

        rows: list[dict[str, str]] = []
        self.skipped_lines = 0
        self.lines_read = 0
        stream = io.StringIO(jsonl_text)
        # Allow the payload limit plus CRLF and one character proving overflow.
        chunk_size = max_line_chars + 3
        for _ in range(max_lines):
            line = stream.readline(chunk_size)
            if not line:
                break
            self.lines_read += 1
            raw = line.removesuffix("\n").removesuffix("\r")
            if len(raw) > max_line_chars:
                while line and not line.endswith("\n"):
                    line = stream.readline(chunk_size)
                self.skipped_lines += 1
                continue
            if not _within_depth(raw, max_depth):
                self.skipped_lines += 1
                continue
            try:
                record = json.loads(raw, parse_constant=_reject_constant)
            except (ValueError, RecursionError):
                self.skipped_lines += 1
                continue
            if not isinstance(record, dict):
                self.skipped_lines += 1
                continue
            row: dict[str, str] = {}
            for field, column in zip(fields, columns, strict=True):
                value = record.get(field, "")
                text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=True)
                row[column] = sanitize_cell(text, max_cell_chars=max_cell_chars)
            rows.append(row)
        self.input_truncated = bool(stream.read(1))
        self._columns = columns
        self._rows = tuple(rows)
