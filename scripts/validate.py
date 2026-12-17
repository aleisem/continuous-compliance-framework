"""Validate the unified control framework data in data/.

Checks that control IDs are well formed, that every control and enhancement in
the NIST SP 800-53B High baseline is mapped at least once, that every
ISO/IEC 27001:2022 Annex A control and every in-scope SOC 2 criterion is mapped
at least once, that the FedRAMP VDR/VER rules and the control map agree in both
directions, and that automation levels use the allowed vocabulary. Exits
non-zero on any failure.

Baseline membership comes from the official NIST OSCAL profiles vendored in
reference/nist-800-53b/, so the Baseline column cannot drift from NIST SP
800-53B and a missing mapping cannot pass unnoticed.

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
NIST_BASELINE_DIR = REPO_ROOT / "reference" / "nist-800-53b"

CONTROL_ID_PATTERN = re.compile(r"^[A-Z]{2,3}-\d{2}$")

# NIST SP 800-53B baselines, lowest first. Low is a subset of Moderate, and
# Moderate is a subset of High.
BASELINE_LEVELS = ("Low", "Moderate", "High")
BASELINE_PROFILES = {
    "Low": "NIST_SP-800-53_rev5_LOW-baseline_profile.json",
    "Moderate": "NIST_SP-800-53_rev5_MODERATE-baseline_profile.json",
    "High": "NIST_SP-800-53_rev5_HIGH-baseline_profile.json",
}

# Cited NIST IDs that sit outside the Low/Moderate/High baselines on purpose:
# PM controls are the organization-wide program management family, PT controls
# and RA-8 belong to the privacy baseline, and AC-2(7) is not baselined at all
# but is still the control a privileged-account program is written against.
ALLOWED_OUTSIDE_HIGH_FAMILIES = ("PM", "PT")
ALLOWED_OUTSIDE_HIGH_IDS = ("RA-8", "AC-2(7)")

# In a NIST cell, an ID is a family code, a number, and an optional enhancement.
NIST_ID_PATTERN = re.compile(r"[A-Z]{2}-\d+(?:\(\d+\))?")
# OSCAL writes the same IDs in lower case, with enhancements after a dot.
OSCAL_ID_PATTERN = re.compile(r"^([a-z]{2})-(\d+)(?:\.(\d+))?$")
# GOV-01 covers every family's policy and procedures control in one row.
EVERY_FAMILY_MINUS_ONE = "-1 control of every family"
# RSK-03 records a scoping decision rather than a control ID.
NO_DIRECT_CONTROL = "No direct control"
# PRV-01 names the privacy family as a whole; it has no single ID to parse.
PRIVACY_FAMILY_TEXT = "PT family"
PRIVACY_BASELINE_LABEL = "Privacy baseline"
NOT_APPLICABLE = "—"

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


def format_nist_id(oscal_id: str) -> str:
    """Turn an OSCAL control ID into control-map form: ac-2.1 becomes AC-2(1)."""
    match = OSCAL_ID_PATTERN.match(oscal_id)
    if not match:
        raise ValueError(f"unrecognized OSCAL control ID: {oscal_id!r}")
    family, number, enhancement = match.groups()
    suffix = f"({int(enhancement)})" if enhancement else ""
    return f"{family.upper()}-{int(number)}{suffix}"


def parse_baseline_profile(path: Path) -> list[str]:
    """Read the with-ids selection out of one OSCAL baseline profile."""
    profile = json.loads(path.read_text(encoding="utf-8"))["profile"]
    ids: list[str] = []
    for item in profile.get("imports") or []:
        for selection in item.get("include-controls") or []:
            ids.extend(format_nist_id(raw) for raw in selection.get("with-ids") or [])
    return ids


def load_baselines(reference_dir: Path = NIST_BASELINE_DIR) -> dict[str, list[str]]:
    """Control and enhancement IDs per NIST SP 800-53B baseline, in profile order."""
    return {
        level: parse_baseline_profile(reference_dir / filename)
        for level, filename in BASELINE_PROFILES.items()
    }


BASELINES = load_baselines()
HIGH_BASELINE = BASELINES["High"]
BASELINE_SETS = {level: set(ids) for level, ids in BASELINES.items()}
# Every family that has controls in the baselines, for GOV-01's "-1 control of
# every family". PM and PT are absent because neither family is baselined.
BASELINE_FAMILIES = sorted({nist_id.split("-", 1)[0] for nist_id in HIGH_BASELINE})


def is_enhancement(nist_id: str) -> bool:
    return "(" in nist_id


def baseline_counts(level: str) -> tuple[int, int]:
    """(base controls, enhancements) in one baseline."""
    ids = BASELINES[level]
    enhancements = sum(1 for nist_id in ids if is_enhancement(nist_id))
    return len(ids) - enhancements, enhancements


def lowest_baseline(nist_id: str) -> str | None:
    """The lowest baseline a control appears in: Low, Moderate, High, or None."""
    for level in BASELINE_LEVELS:
        if nist_id in BASELINE_SETS[level]:
            return level
    return None


def is_allowed_outside_high(nist_id: str) -> bool:
    family = nist_id.split("-", 1)[0]
    return family in ALLOWED_OUTSIDE_HIGH_FAMILIES or nist_id in ALLOWED_OUTSIDE_HIGH_IDS


def allowed_outside_high_ids(controls: list[dict]) -> list[str]:
    """Allow-listed IDs the control map actually cites, in NIST order."""
    cited = {
        nist_id
        for control in controls
        for nist_id in extract_nist_ids(control.get("nist_800_53"))
        if nist_id not in BASELINE_SETS["High"] and is_allowed_outside_high(nist_id)
    }
    return sorted(cited, key=nist_sort_key)


def nist_sort_key(nist_id: str) -> tuple[str, int, int]:
    match = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", nist_id)
    if not match:
        return ("ZZ", 10**6, 10**6)
    family, number, enhancement = match.groups()
    return (family, int(number), int(enhancement or 0))


def extract_nist_ids(entries: list[str] | None) -> list[str]:
    """Turn one control's NIST cell into IDs, keeping control-map order.

    GOV-01's "the -1 control of every family" expands to every baselined
    family's -1 control. PRV-01's "PT family" names a family rather than an ID,
    and RSK-03's "No direct control" records a scoping decision, so both yield
    nothing.
    """
    found: list[str] = []

    def add(nist_id: str) -> None:
        if nist_id not in found:
            found.append(nist_id)

    for entry in entries or []:
        if NO_DIRECT_CONTROL.lower() in entry.lower():
            continue
        if PRIVACY_FAMILY_TEXT in entry:
            continue
        for nist_id in NIST_ID_PATTERN.findall(entry):
            add(nist_id)
        if EVERY_FAMILY_MINUS_ONE in entry:
            for family in BASELINE_FAMILIES:
                add(f"{family}-1")
    return found


def baseline_label(entries: list[str] | None) -> str:
    """The Baseline column value NIST SP 800-53B implies for one NIST cell.

    Reads as "L/M/H" when the row's base controls are in Low, with "M/H:" and
    "H only:" naming the IDs that enter higher up, "Program (PM)" for program
    management controls, and "Not baselined:" for anything outside all three.
    """
    if any(PRIVACY_FAMILY_TEXT in entry for entry in entries or []):
        return PRIVACY_BASELINE_LABEL

    per_level: dict[str, list[str]] = {level: [] for level in BASELINE_LEVELS}
    program: list[str] = []
    unbaselined: list[str] = []
    for nist_id in extract_nist_ids(entries):
        level = lowest_baseline(nist_id)
        if level:
            per_level[level].append(nist_id)
        elif nist_id.startswith("PM-"):
            program.append(nist_id)
        else:
            unbaselined.append(nist_id)

    parts: list[str] = []
    if per_level["Low"]:
        parts.append("L/M/H")
        if per_level["Moderate"]:
            parts.append("M/H: " + ", ".join(per_level["Moderate"]))
        if per_level["High"]:
            parts.append("H only: " + ", ".join(per_level["High"]))
    elif per_level["Moderate"] and not per_level["High"]:
        parts.append("M/H")
    elif per_level["High"] and not per_level["Moderate"]:
        parts.append("H only: " + ", ".join(per_level["High"]))
    elif per_level["Moderate"] and per_level["High"]:
        parts.append("M/H: " + ", ".join(per_level["Moderate"]))
        parts.append("H only: " + ", ".join(per_level["High"]))
    if program:
        parts.append("Program (PM)")
    if unbaselined:
        parts.append("Not baselined: " + ", ".join(unbaselined))
    return "; ".join(parts) if parts else NOT_APPLICABLE


def nist_mapping(controls: list[dict]) -> dict[str, list[dict]]:
    """NIST ID to the unified controls that cite it, in control-map order."""
    mapping: dict[str, list[dict]] = {}
    for control in controls:
        for nist_id in extract_nist_ids(control.get("nist_800_53")):
            mapping.setdefault(nist_id, []).append(control)
    return mapping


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


def check_nist_high_coverage(controls: list[dict], rules: list[dict]) -> list[str]:
    """Every control and enhancement in the High baseline needs a unified control."""
    mapped = set(nist_mapping(controls))
    errors = []
    for level in BASELINE_LEVELS:
        missing = [nist_id for nist_id in BASELINES[level] if nist_id not in mapped]
        if missing:
            base = [nist_id for nist_id in missing if not is_enhancement(nist_id)]
            enhancements = [nist_id for nist_id in missing if is_enhancement(nist_id)]
            errors.append(
                f"{len(missing)} of {len(BASELINES[level])} NIST SP 800-53B {level} "
                f"baseline items unmapped ({len(base)} base controls, "
                f"{len(enhancements)} enhancements): {missing}"
            )
    return errors


def check_nist_ids_in_high_baseline(controls: list[dict], rules: list[dict]) -> list[str]:
    """Catch typos: a cited ID must be in the High baseline or on the allow-list."""
    errors = []
    for control in controls:
        for nist_id in extract_nist_ids(control.get("nist_800_53")):
            if nist_id in BASELINE_SETS["High"] or is_allowed_outside_high(nist_id):
                continue
            errors.append(
                f"control {control['id']} cites {nist_id}, which is not in the NIST "
                "SP 800-53B High baseline and is not allow-listed"
            )
    return errors


def check_baseline_column(controls: list[dict], rules: list[dict]) -> list[str]:
    """The Baseline column must match what the NIST profiles say."""
    errors = []
    for control in controls:
        expected = baseline_label(control.get("nist_800_53"))
        actual = control.get("baseline") or NOT_APPLICABLE
        if actual != expected:
            errors.append(
                f"control {control['id']} baseline is {actual!r}, "
                f"NIST SP 800-53B gives {expected!r}"
            )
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
    ("NIST SP 800-53B High baseline coverage", check_nist_high_coverage),
    ("NIST IDs within the High baseline", check_nist_ids_in_high_baseline),
    ("Baseline column matches NIST SP 800-53B", check_baseline_column),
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


def nist_coverage(controls: list[dict], level: str) -> tuple[int, int]:
    """(mapped, total) items in one baseline."""
    mapped = set(nist_mapping(controls))
    ids = BASELINES[level]
    return sum(1 for nist_id in ids if nist_id in mapped), len(ids)


def print_nist_summary(controls: list[dict]) -> None:
    print("\nNIST SP 800-53B coverage (from reference/nist-800-53b/):")
    print(f"{'Baseline':<12}{'Mapped':>8}{'Total':>7}{'Base':>7}{'Enh':>6}{'%':>6}")
    for level in reversed(BASELINE_LEVELS):
        mapped, total = nist_coverage(controls, level)
        base, enhancements = baseline_counts(level)
        print(
            f"{level:<12}{mapped:>8}{total:>7}{base:>7}{enhancements:>6}"
            f"{mapped / total * 100:>5.0f}%"
        )
    allow_listed = allowed_outside_high_ids(controls)
    print(
        f"\nCited outside the High baseline on purpose ({len(allow_listed)}): "
        + ", ".join(allow_listed)
    )
    print(
        "  PM controls are program management, PT controls and RA-8 are the privacy "
        "baseline, and AC-2(7) is not baselined."
    )


def print_summary(controls: list[dict], rules: list[dict]) -> None:
    table = domain_summary(controls)
    print_nist_summary(controls)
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
