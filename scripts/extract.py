"""Extract the unified control framework workbook into data/.

The framework is maintained in a working spreadsheet that also holds personal
notes, so that file isn't published. Everything that makes up the framework is
in the repository: the data in data/, and dist/unified-control-framework.xlsx,
a complete workbook rebuilt from that data.

This script reads the working spreadsheet and writes the Control map tab plus
the four tables on the VDR & VER rules tab to CSV and JSON under data/. The
import is re-runnable and does not rewrite any mapping: cell text is copied
exactly, and the only transformation is splitting comma-separated mapping cells
into arrays in the JSON output.

Usage:
    python scripts/extract.py [path/to/workbook.xlsx]
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import date, datetime
from pathlib import Path

from openpyxl import load_workbook

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
DEFAULT_WORKBOOK = REPO_ROOT / "Unified control framework FedRAMP ISO 27001 SOC 2.xlsx"

# Cells holding exactly this mean "not applicable" and become null in JSON.
NOT_APPLICABLE = "—"

CONTROL_FIELDS = {
    "ID": "id",
    "Domain": "domain",
    "Control": "control",
    "Control statement": "control_statement",
    "NIST 800-53 Rev 5 (FedRAMP)": "nist_800_53",
    "Baseline (NIST 800-53B)": "baseline",
    "ISO 27001:2022": "iso_27001",
    "SOC 2 TSC": "soc2_tsc",
    "FedRAMP VDR / VER rules": "vdr_ver_rules",
    "Automation approach": "automation_approach",
    "Evidence": "evidence",
    "Frequency": "frequency",
    "Owner": "owner",
    "Automation level": "automation_level",
}
CONTROL_LIST_FIELDS = {"nist_800_53", "iso_27001", "soc2_tsc", "vdr_ver_rules"}

RULE_FIELDS = {
    "Rule ID": "rule_id",
    "Rule": "rule",
    "Obligation": "obligation",
    "What it requires": "what_it_requires",
    "Timeframe": "timeframe",
    "Unified control(s)": "unified_controls",
}
RULE_LIST_FIELDS = {"unified_controls"}


def cell_text(value) -> str:
    """Normalize a cell to the text we persist, preserving the original wording."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def split_mappings(text: str) -> list[str]:
    """Split a comma-separated mapping cell, ignoring commas inside parentheses."""
    items: list[str] = []
    depth = 0
    current = ""
    for char in text:
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(depth - 1, 0)
        if char == "," and depth == 0:
            items.append(current)
            current = ""
        else:
            current += char
    items.append(current)
    return [item.strip() for item in items if item.strip()]


def to_record(headers: list[str], row: list[str], field_map: dict[str, str],
              list_fields: set[str]) -> dict:
    record: dict[str, object] = {}
    for header, value in zip(headers, row):
        key = field_map[header]
        if value == NOT_APPLICABLE or value == "":
            record[key] = None
        elif key in list_fields:
            record[key] = split_mappings(value)
        else:
            record[key] = value
    return record


def read_table(worksheet, header_row: int, columns: int) -> tuple[list[str], list[list[str]]]:
    """Read a table that starts at header_row and ends at the first blank row."""
    headers = [cell_text(c.value) for c in worksheet[header_row][:columns]]
    rows: list[list[str]] = []
    for row in worksheet.iter_rows(min_row=header_row + 1, max_col=columns):
        values = [cell_text(c.value) for c in row]
        if not any(values):
            break
        rows.append(values)
    return headers, rows


def find_titled_tables(worksheet, first_row: int) -> list[tuple[str, int]]:
    """Find (title, header_row) for each sub-table marked by a bold title row."""
    tables: list[tuple[str, int]] = []
    for row in worksheet.iter_rows(min_row=first_row, max_col=1):
        cell = row[0]
        if cell.value and cell.font and cell.font.bold:
            tables.append((cell_text(cell.value), cell.row + 1))
    return tables


def table_width(worksheet, header_row: int) -> int:
    width = 0
    for cell in worksheet[header_row]:
        if cell.value is not None:
            width = cell.column
    return width


def write_csv(path: Path, headers: list[str], rows: list[list[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(headers)
        writer.writerows(rows)
    print(f"wrote {path.relative_to(REPO_ROOT)} ({len(rows)} rows)")


def write_json(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(records, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    print(f"wrote {path.relative_to(REPO_ROOT)} ({len(records)} records)")


def main(argv: list[str]) -> int:
    workbook_path = Path(argv[1]).resolve() if len(argv) > 1 else DEFAULT_WORKBOOK
    if not workbook_path.exists():
        print(f"workbook not found: {workbook_path}", file=sys.stderr)
        return 1

    workbook = load_workbook(workbook_path, data_only=True)

    controls_sheet = workbook["Control map"]
    headers, rows = read_table(controls_sheet, header_row=1, columns=len(CONTROL_FIELDS))
    unknown = set(headers) - set(CONTROL_FIELDS)
    if unknown:
        print(f"unexpected Control map columns: {sorted(unknown)}", file=sys.stderr)
        return 1
    write_csv(DATA_DIR / "controls.csv", headers, rows)
    write_json(
        DATA_DIR / "controls.json",
        [to_record(headers, row, CONTROL_FIELDS, CONTROL_LIST_FIELDS) for row in rows],
    )

    rules_sheet = workbook["VDR & VER rules"]
    rule_headers, rule_rows = read_table(rules_sheet, header_row=1, columns=len(RULE_FIELDS))
    unknown = set(rule_headers) - set(RULE_FIELDS)
    if unknown:
        print(f"unexpected VDR & VER columns: {sorted(unknown)}", file=sys.stderr)
        return 1
    write_csv(DATA_DIR / "vdr-ver-rules.csv", rule_headers, rule_rows)
    write_json(
        DATA_DIR / "vdr-ver-rules.json",
        [to_record(rule_headers, row, RULE_FIELDS, RULE_LIST_FIELDS) for row in rule_rows],
    )

    # The three reference tables further down the sheet, each introduced by a
    # bold title row. Order on the sheet is PAIN scale, timeframes, key dates.
    sub_tables = find_titled_tables(rules_sheet, first_row=len(rule_rows) + 2)
    expected = ["pain-scale.csv", "pain-timeframes.csv", "key-dates.csv"]
    if len(sub_tables) != len(expected):
        print(
            f"expected {len(expected)} titled tables on the rules tab, found "
            f"{[title for title, _ in sub_tables]}",
            file=sys.stderr,
        )
        return 1
    for (title, header_row), filename in zip(sub_tables, expected):
        width = table_width(rules_sheet, header_row)
        sub_headers, sub_rows = read_table(rules_sheet, header_row, width)
        write_csv(DATA_DIR / filename, sub_headers, sub_rows)
        print(f"  from table: {title}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
