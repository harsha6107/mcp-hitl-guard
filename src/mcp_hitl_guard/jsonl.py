"""Bounded, allowlisted JSON Lines attachment search."""

from __future__ import annotations

import io
import json
import os
import stat
from collections.abc import Sequence
from pathlib import Path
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

    @classmethod
    def from_path(  # type: ignore[override]
        cls,
        path: str | os.PathLike[str],
        *,
        allowed_fields: Sequence[str],
        max_bytes: int = 5_000_000,
        max_lines: int = 25_000,
        max_line_chars: int = 16_384,
        max_depth: int = 8,
        max_cell_chars: int = 200,
    ) -> SafeJsonlView:
        """Safely load a regular UTF-8 JSONL file from disk within ``max_bytes``."""
        if max_bytes < 1:
            raise ValueError("max_bytes must be >= 1")
        target = Path(path)
        flags = os.O_RDONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        try:
            fd = os.open(target, flags)
        except IsADirectoryError:
            raise ValueError("JSONL path must be a regular file.") from None
        except PermissionError:
            if target.is_dir():
                raise ValueError("JSONL path must be a regular file.") from None
            raise

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("JSONL path must be a regular file.")
            if st.st_size > max_bytes:
                raise ValueError("JSONL input exceeds max_bytes.")
            with os.fdopen(fd, "rb") as fp:
                fd = -1
                data = fp.read(max_bytes + 1)
        finally:
            if fd >= 0:
                os.close(fd)

        return cls.from_bytes(
            data,
            allowed_fields=allowed_fields,
            max_bytes=max_bytes,
            max_lines=max_lines,
            max_line_chars=max_line_chars,
            max_depth=max_depth,
            max_cell_chars=max_cell_chars,
        )

    @classmethod
    def from_bytes(  # type: ignore[override]
        cls,
        data: bytes,
        *,
        allowed_fields: Sequence[str],
        max_bytes: int = 5_000_000,
        max_lines: int = 25_000,
        max_line_chars: int = 16_384,
        max_depth: int = 8,
        max_cell_chars: int = 200,
    ) -> SafeJsonlView:
        """Read size-limited UTF-8 JSON Lines data with an optional byte order mark."""
        if max_bytes < 1:
            raise ValueError("max_bytes must be >= 1")
        if len(data) > max_bytes:
            raise ValueError("JSONL input exceeds max_bytes.")
        try:
            jsonl_text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("JSONL input must be valid UTF-8.") from None

        return cls(
            jsonl_text,
            allowed_fields=allowed_fields,
            max_lines=max_lines,
            max_line_chars=max_line_chars,
            max_depth=max_depth,
            max_cell_chars=max_cell_chars,
        )
