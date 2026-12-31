"""Read-only, prompt-injection-hardened CSV/TSV row search for untrusted attachments."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import stat
import string
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

# Escaping punctuation keeps cell text literal inside a Markdown table.
_MARKDOWN_ESCAPES = str.maketrans({char: "\\" + char for char in string.punctuation})
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class TabularSearchResult:
    """Bounded, sanitized read-only row search result safe to return to an LLM tool caller."""

    columns: tuple[str, ...]
    rows: tuple[dict[str, str], ...]
    total_scanned: int
    truncated: bool


def sanitize_cell(value: str, *, max_cell_chars: int = 200) -> str:
    """Neutralize spreadsheet formula prefixes, strip control bytes, and cap cell length."""
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if cleaned.startswith(_FORMULA_PREFIXES):
        cleaned = "'" + cleaned
    if len(cleaned) > max_cell_chars:
        return cleaned[: max_cell_chars - 1] + "…"
    return cleaned


class SafeTabularView:
    """Query untrusted CSV/TSV text through strict column projection and row limits."""

    def __init__(
        self,
        csv_text: str,
        *,
        delimiter: str = ",",
        allowed_columns: Sequence[str] | None = None,
        max_rows_scanned: int = 25_000,
        max_cell_chars: int = 200,
    ) -> None:
        if len(delimiter) != 1 or delimiter in {'"', "'", "\r", "\n", "\x00"}:
            raise ValueError("delimiter must be a single non-quote, non-newline character")
        if max_rows_scanned < 1:
            raise ValueError("max_rows_scanned must be >= 1")
        if max_cell_chars < 8:
            raise ValueError("max_cell_chars must be >= 8")

        # Python 3.10's stdlib csv reader raises `_csv.Error: line contains NUL`
        # before sanitize_cell can strip control bytes; remove NULs up front.
        reader = csv.DictReader(io.StringIO(csv_text.replace("\x00", "")), delimiter=delimiter)
        raw_headers = [h.strip() for h in (reader.fieldnames or []) if h and h.strip()]
        if not raw_headers:
            raise ValueError("Tabular input does not contain a valid header row.")

        if allowed_columns is not None:
            allow_set = {c.strip() for c in allowed_columns}
            selected = tuple(h for h in raw_headers if h in allow_set)
            if not selected:
                raise ValueError("None of the allowed_columns exist in the tabular header.")
        else:
            selected = tuple(sanitize_cell(h, max_cell_chars=64) for h in raw_headers)

        self._raw_to_clean_col: dict[str, str] = {
            raw: sanitize_cell(raw, max_cell_chars=64)
            for raw in raw_headers
            if (allowed_columns is None or raw in selected)
        }
        self._columns: tuple[str, ...] = tuple(self._raw_to_clean_col.values())

        parsed_rows: list[dict[str, str]] = []
        for idx, row in enumerate(reader):
            if idx >= max_rows_scanned:
                break
            clean_row: dict[str, str] = {}
            for raw_col, clean_col in self._raw_to_clean_col.items():
                raw_val = row.get(raw_col) or ""
                clean_row[clean_col] = sanitize_cell(raw_val, max_cell_chars=max_cell_chars)
            parsed_rows.append(clean_row)

        self._rows: tuple[dict[str, str], ...] = tuple(parsed_rows)

    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        *,
        max_bytes: int = 5_000_000,
        delimiter: str = ",",
        allowed_columns: Sequence[str] | None = None,
        max_rows_scanned: int = 25_000,
        max_cell_chars: int = 200,
    ) -> SafeTabularView:
        """Read size-limited UTF-8 data with an optional byte order mark."""
        if max_bytes < 1:
            raise ValueError("max_bytes must be >= 1")
        if len(data) > max_bytes:
            raise ValueError("Tabular input exceeds max_bytes.")
        try:
            csv_text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("Tabular input must be valid UTF-8.") from None

        return cls(
            csv_text,
            delimiter=delimiter,
            allowed_columns=allowed_columns,
            max_rows_scanned=max_rows_scanned,
            max_cell_chars=max_cell_chars,
        )

    @classmethod
    def from_path(
        cls,
        path: str | os.PathLike[str],
        *,
        max_bytes: int = 5_000_000,
        delimiter: str = ",",
        allowed_columns: Sequence[str] | None = None,
        max_rows_scanned: int = 25_000,
        max_cell_chars: int = 200,
    ) -> SafeTabularView:
        """Safely load a regular UTF-8 CSV/TSV file from disk within ``max_bytes``."""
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
            raise ValueError("Tabular path must be a regular file.") from None
        except PermissionError:
            if target.is_dir():
                raise ValueError("Tabular path must be a regular file.") from None
            raise

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Tabular path must be a regular file.")
            if st.st_size > max_bytes:
                raise ValueError("Tabular input exceeds max_bytes.")
            with os.fdopen(fd, "rb") as fp:
                fd = -1
                data = fp.read(max_bytes + 1)
        finally:
            if fd >= 0:
                os.close(fd)

        return cls.from_bytes(
            data,
            max_bytes=max_bytes,
            delimiter=delimiter,
            allowed_columns=allowed_columns,
            max_rows_scanned=max_rows_scanned,
            max_cell_chars=max_cell_chars,
        )

    @classmethod
    def from_tsv(
        cls,
        tsv_text: str,
        *,
        allowed_columns: Sequence[str] | None = None,
        max_rows_scanned: int = 25_000,
        max_cell_chars: int = 200,
    ) -> SafeTabularView:
        """Read tab-separated text with the same projection, sanitization and bounds."""
        return cls(
            tsv_text,
            delimiter="\t",
            allowed_columns=allowed_columns,
            max_rows_scanned=max_rows_scanned,
            max_cell_chars=max_cell_chars,
        )

    @classmethod
    def from_tsv_bytes(
        cls,
        data: bytes,
        *,
        allowed_columns: Sequence[str] | None = None,
        max_bytes: int = 5_000_000,
        max_rows_scanned: int = 25_000,
        max_cell_chars: int = 200,
    ) -> SafeTabularView:
        """Read size-limited UTF-8 TSV bytes, with the same bounds as ``from_bytes``."""
        return cls.from_bytes(
            data,
            max_bytes=max_bytes,
            delimiter="\t",
            allowed_columns=allowed_columns,
            max_rows_scanned=max_rows_scanned,
            max_cell_chars=max_cell_chars,
        )

    @classmethod
    def from_tsv_path(
        cls,
        path: str | os.PathLike[str],
        *,
        allowed_columns: Sequence[str] | None = None,
        max_bytes: int = 5_000_000,
        max_rows_scanned: int = 25_000,
        max_cell_chars: int = 200,
    ) -> SafeTabularView:
        """Safely load a regular UTF-8 TSV file from disk within ``max_bytes``."""
        return cls.from_path(
            path,
            max_bytes=max_bytes,
            delimiter="\t",
            allowed_columns=allowed_columns,
            max_rows_scanned=max_rows_scanned,
            max_cell_chars=max_cell_chars,
        )

    @property
    def columns(self) -> tuple[str, ...]:
        return self._columns

    def search(self, query: str, *, limit: int = 10) -> TabularSearchResult:
        """Return up to `limit` sanitized rows matching all whitespace-separated query tokens."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")
        tokens = [t.lower() for t in query.strip().split() if t]
        matches: list[dict[str, str]] = []
        truncated = False

        for row in self._rows:
            haystack = " ".join(row.values()).lower()
            if all(tok in haystack for tok in tokens):
                if len(matches) >= limit:
                    truncated = True
                    break
                matches.append(dict(row))

        return TabularSearchResult(
            columns=self._columns,
            rows=tuple(matches),
            total_scanned=len(self._rows),
            truncated=truncated,
        )

    def format_json(self, query: str, *, limit: int = 10) -> str:
        """Serialize the bounded search result, including its columns and truncation flag."""
        return _format_result_json(self.search(query, limit=limit))

    def format_markdown(self, query: str = "", *, limit: int = 10) -> str:
        """Render the first `limit` sanitized rows, optionally filtered by `query`, as Markdown."""
        return _format_result_markdown(self.search(query, limit=limit))


def _format_result_json(result: TabularSearchResult) -> str:
    return json.dumps(asdict(result), ensure_ascii=False)


def _format_result_markdown(result: TabularSearchResult) -> str:
    def table_row(cells: Sequence[str]) -> str:
        escaped = (" ".join(cell.splitlines()).translate(_MARKDOWN_ESCAPES) for cell in cells)
        return "| " + " | ".join(escaped) + " |"

    lines = [table_row(result.columns), "| " + " | ".join("---" for _ in result.columns) + " |"]
    lines.extend(table_row([row[col] for col in result.columns]) for row in result.rows)
    return "\n".join(lines)
