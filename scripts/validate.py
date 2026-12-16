"""Validate the unified control framework data in data/.

Checks that control IDs are well formed, that every ISO/IEC 27001:2022 Annex A
control and every in-scope SOC 2 criterion is mapped at least once, that the
FedRAMP VDR/VER rules and the control map agree in both directions, and that
automation levels use the allowed vocabulary. Exits non-zero on any failure.

Usage:
    python scripts/validate.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"

CONTROL_ID_PATTERN = re.compile(r"^[A-Z]{2,3}-\d{2}$")

ISO_ANNEX_A = (
    [f"A.5.{n}" for n in range(1, 38)]
    + [f"A.6.{n}" for n in range(1, 9)]
    + [f"A.7.{n}" for n in range(1, 15)]
    + [f"A.8.{n}" for n in range(1, 35)]
)

# AICPA 2017 Trust Services Criteria: Security (common criteria), Availability,
# and Confidentiality. Privacy (P-series) is out of scope for this framework.
SOC2_CRITERIA = (
    [f"CC1.{n}" for n in range(1, 6)]
    + [f"CC2.{n}" for n in range(1, 4)]
    + [f"CC3.{n}" for n in range(1, 5)]
    + [f"CC4.{n}" for n in range(1, 3)]
    + [f"CC5.{n}" for n in range(1, 4)]
    + [f"CC6.{n}" for n in range(1, 9)]
    + [f"CC7.{n}" for n in range(1, 6)]
    + ["CC8.1"]
    + [f"CC9.{n}" for n in range(1, 3)]
    + [f"A1.{n}" for n in range(1, 4)]
    + [f"C1.{n}" for n in range(1, 3)]
)

AUTOMATION_LEVELS = ["Fully automated", "Partially automated", "Manual"]

ISO_RANGE_PATTERN = re.compile(r"^A\.(\d)\.(\d+)\s+through\s+A\.(\d)\.(\d+)$")
ISO_CONTROL_PATTERN = re.compile(r"^A\.\d\.\d+$")
SOC2_CRITERION_PATTERN = re.compile(r"\b(?:CC\d+\.\d+|A1\.\d+|C1\.\d+)\b")


def load_data(data_dir: Path = DATA_DIR) -> tuple[list[dict], list[dict]]:
    controls = json.loads((data_dir / "controls.json").read_text(encoding="utf-8"))
    rules = json.loads((data_dir / "vdr-ver-rules.json").read_text(encoding="utf-8"))
    return controls, rules


def expand_iso_references(entries: list[str] | None) -> set[str]:
    """Turn one control's ISO cell into Annex A IDs, expanding 'A.7.1 through A.7.14'."""
    found: set[str] = set()
    for entry in entries or []:
        entry = entry.strip()
        match = ISO_RANGE_PATTERN.match(entry)
        if match:
            family, start, end_family, end = match.groups()
            if family != end_family:
                continue
            found.update(f"A.{family}.{n}" for n in range(int(start), int(end) + 1))
        elif ISO_CONTROL_PATTERN.match(entry):
            found.add(entry)
    return found


def extract_soc2_criteria(entries: list[str] | None) -> set[str]:
    found: set[str] = set()
    for entry in entries or []:
        found.update(SOC2_CRITERION_PATTERN.findall(entry))
    return found


def check_control_ids(controls: list[dict], rules: list[dict]) -> list[str]:
    errors = []
    seen: set[str] = set()
    for control in controls:
        control_id = control["id"]
        if not CONTROL_ID_PATTERN.match(control_id or ""):
            errors.append(f"control ID {control_id!r} does not match ^[A-Z]{{2,3}}-\\d{{2}}$")
        if control_id in seen:
            errors.append(f"duplicate control ID {control_id!r}")
        seen.add(control_id)
    return errors


def check_iso_coverage(controls: list[dict], rules: list[dict]) -> list[str]:
    mapped: set[str] = set()
    for control in controls:
        mapped |= expand_iso_references(control.get("iso_27001"))
    missing = [c for c in ISO_ANNEX_A if c not in mapped]
    unknown = sorted(mapped - set(ISO_ANNEX_A))
    errors = []
    if missing:
        errors.append(f"{len(missing)} ISO 27001:2022 Annex A controls unmapped: {missing}")
    if unknown:
        errors.append(f"ISO references that are not Annex A controls: {unknown}")
    return errors


def check_soc2_coverage(controls: list[dict], rules: list[dict]) -> list[str]:
    mapped: set[str] = set()
    for control in controls:
        mapped |= extract_soc2_criteria(control.get("soc2_tsc"))
    missing = [c for c in SOC2_CRITERIA if c not in mapped]
    unknown = sorted(mapped - set(SOC2_CRITERIA))
    errors = []
    if missing:
        errors.append(f"{len(missing)} SOC 2 criteria unmapped: {missing}")
    if unknown:
        errors.append(f"SOC 2 references outside the in-scope criteria: {unknown}")
    return errors


def check_vdr_ver_consistency(controls: list[dict], rules: list[dict]) -> list[str]:
    errors = []
    control_ids = {control["id"] for control in controls}
    rule_ids = {rule["rule_id"] for rule in rules}

    for rule in rules:
        for control_id in rule.get("unified_controls") or []:
            if control_id not in control_ids:
                errors.append(
                    f"rule {rule['rule_id']} maps to unknown control {control_id!r}"
                )
        if not rule.get("unified_controls"):
            errors.append(f"rule {rule['rule_id']} maps to no unified control")

    for control in controls:
        for rule_id in control.get("vdr_ver_rules") or []:
            if rule_id not in rule_ids:
                errors.append(
                    f"control {control['id']} cites unknown VDR/VER rule {rule_id!r}"
                )
    return errors


def check_automation_levels(controls: list[dict], rules: list[dict]) -> list[str]:
    return [
        f"control {control['id']} has automation level {control.get('automation_level')!r}"
        for control in controls
        if control.get("automation_level") not in AUTOMATION_LEVELS
    ]


CHECKS = [
    ("control IDs", check_control_ids),
    ("ISO 27001:2022 Annex A coverage", check_iso_coverage),
    ("SOC 2 criteria coverage", check_soc2_coverage),
    ("VDR/VER two-way consistency", check_vdr_ver_consistency),
    ("automation levels", check_automation_levels),
]


def run_checks(controls: list[dict], rules: list[dict]) -> list[str]:
    errors: list[str] = []
    for _, check in CHECKS:
        errors.extend(check(controls, rules))
    return errors


def domain_summary(controls: list[dict]) -> pd.DataFrame:
    """Controls per domain with automation-level counts, in control ID order."""
    frame = pd.DataFrame(controls)
    table = pd.crosstab(frame["domain"], frame["automation_level"])
    for level in AUTOMATION_LEVELS:
        if level not in table.columns:
            table[level] = 0
    table = table[AUTOMATION_LEVELS]
    table.insert(0, "Controls", table.sum(axis=1))
    table["% fully automated"] = (table["Fully automated"] / table["Controls"] * 100).round(0)
    order = frame.drop_duplicates("domain")["domain"].tolist()
    return table.loc[order]


def automation_summary(controls: list[dict]) -> dict[str, int]:
    return {
        level: sum(1 for c in controls if c.get("automation_level") == level)
        for level in AUTOMATION_LEVELS
    }


def print_summary(controls: list[dict], rules: list[dict]) -> None:
    table = domain_summary(controls)
    print(f"\nCoverage summary: {len(controls)} unified controls, {len(rules)} VDR/VER rules")
    print(f"{'Domain':<28}{'Controls':>9}{'Full':>6}{'Partial':>9}{'Manual':>8}{'% full':>8}")
    for domain, row in table.iterrows():
        print(
            f"{domain:<28}{int(row['Controls']):>9}{int(row['Fully automated']):>6}"
            f"{int(row['Partially automated']):>9}{int(row['Manual']):>8}"
            f"{int(row['% fully automated']):>8}"
        )
    counts = automation_summary(controls)
    total = len(controls)
    print("\nAutomation level:")
    for level, count in counts.items():
        print(f"  {level:<22}{count:>4}  ({count / total * 100:.0f}%)")


def main() -> int:
    controls, rules = load_data()
    failures = 0
    for name, check in CHECKS:
        errors = check(controls, rules)
        if errors:
            failures += len(errors)
            print(f"FAIL  {name}")
            for error in errors:
                print(f"      {error}")
        else:
            print(f"ok    {name}")

    print_summary(controls, rules)

    if failures:
        print(f"\n{failures} validation error(s)")
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
