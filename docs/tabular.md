# Searching untrusted attachments

Use bounded, projected views to extract text from uploaded tables without
treating the table as instructions. Select only the columns or fields that
the tool needs. Apply upload and request size limits before constructing
a view, and authorize access to the attachment independently.

## What cell sanitization does

`sanitize_cell` removes control characters (preserving normal line breaks
and tabs), trims surrounding whitespace, prefixes formula-style values
such as `=1+1` and `@SUM(...)` with an apostrophe, and uses an ellipsis
when the displayed string exceeds `max_cell_chars`. The actual cell
text is still untrusted.

CSV and JSONL can render bounded search results as JSON or a Markdown
table: Markdown punctuation is escaped and multiline cells are flattened
so a value cannot create additional table rows. JSON serialization preserves
the sanitized values as data. These are formatting safeguards rather than
guarantees against all prompt injection or unsafe downstream execution.

## CSV and TSV

`SafeTabularView` accepts text, optional `allowed_columns`, a row cap, and
a cell-length cap. It uses comma delimiters by default; `from_tsv` selects
tabs, and `delimiter` selects another allowed single character (not a
quote, NUL or line break). `search` matches all whitespace-separated
query tokens case-insensitively in retained cells. Its `limit` must be
between 1 and 100. `total_scanned` describes retained rows, whereas
`truncated` indicates extra matching rows beyond the result limit.

```python
from mcp_hitl_guard import SafeTabularView

csv = SafeTabularView(
    "sku,description,private_note\nA1,@SUM(1+1),hidden\nA2,bearing,hidden\n",
    allowed_columns=("sku", "description"),
)
assert csv.search("A1").rows[0] == {"sku": "A1", "description": "'@SUM(1+1)"}
assert "private_note" not in csv.format_json("")
assert csv.search("", limit=1).truncated

tsv = SafeTabularView.from_tsv("sku\tdescription\nA2\tbearing\n")
assert tsv.search("bearing").rows[0]["sku"] == "A2"

tsv_bytes = SafeTabularView.from_tsv_bytes(
    b"sku\tdescription\nA3\tchain\n", allowed_columns=("sku",)
)
assert tsv_bytes.search("A3").rows[0] == {"sku": "A3"}
```

For TSV attachments, `from_tsv_bytes` and `from_tsv_path` are the byte and
file counterparts of `from_tsv`: they fix the tab delimiter and otherwise
behave like `from_bytes` and `from_path`, including BOM stripping, the
regular-file check, `max_bytes`, projection and formula sanitization.

The row and cell caps bound retained data, not the input size or the
parser's memory usage.

## JSON Lines

Each physical line should contain a JSON object. `allowed_fields` projects
explicit top-level fields; missing fields are empty, and non-string values
are serialized as JSON text and sanitized. `max_depth` includes the root
object. Oversized lines, malformed JSON, non-object rows, non-finite JSON
constants and over-depth lines are skipped. `max_lines` counts all physical
lines, including rejected or blank lines. Use `input_truncated` to tell
whether ingestion stopped with unread input and `search().truncated` for
the independent match limit.

```python
from mcp_hitl_guard import SafeJsonlView

view = SafeJsonlView(
    '{"sku":"A1","description":"bearing"}\n'
    '{"sku":"A2","description":{"nested":{"too":"deep"}}}\n',
    allowed_fields=("sku", "description"),
    max_depth=2,
)
assert view.skipped_lines == 1
assert view.lines_read == 2
assert view.search("bearing").rows[0]["sku"] == "A1"
```

## XLSX

Install the optional extra with `pip install 'mcp-hitl-guard[xlsx]'`.
`SafeXlsxView` opens one sheet read-only and with `data_only=True`:
formulas are not evaluated, only cached values if present. Macros,
embedded objects and external links are refused. File size, uncompressed
size, sheet count, column count, row count and cell length are bounded.
Select the sheet and allowlist explicitly if the workbook is not trusted.

```python
from io import BytesIO

from openpyxl import Workbook
from mcp_hitl_guard.contrib import SafeXlsxView

book = Workbook()
sheet = book.active
assert sheet is not None
sheet.append(["sku", "description", "private_note"])
sheet.append(["A1", "@SUM(1+1)", "hidden"])
sheet.append(["A2", "=1+1", "hidden"])
buffer = BytesIO()
book.save(buffer)
book.close()

view = SafeXlsxView(
    buffer.getvalue(), allowed_columns=("sku", "description")
)
assert view.search("A1").rows[0]["description"] == "'@SUM(1+1)"
assert view.search("A2").rows[0]["description"] == ""
assert "private_note" not in view.columns
```

Sanitized attachment contents remain untrusted. Keep approval and scope
checks separate from parsing and searching. See the [threat model](threat-model.md)
for security boundaries and non-goals.
