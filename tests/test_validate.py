"""Tests for the framework validators.

Each validator gets a passing fixture and a failing fixture. The fixtures are
small synthetic datasets, not the real framework, so a mapping change in data/
cannot quietly weaken the tests. The committed data is exercised separately by
test_real_data_passes_all_checks.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import validate  # noqa: E402


def high_baseline_ids(exclude: set[str] | None = None) -> list[str]:
    """Every ID in the High baseline, so the fixture starts at full coverage."""
    excluded = exclude or set()
    return [nist_id for nist_id in validate.BASELINES["High"] if nist_id not in excluded]


def make_controls() -> list[dict]:
    """Two controls that together satisfy every coverage check."""
    return [
        {
            "id": "GOV-01",
            "domain": "Governance & Policy",
            "control": "Policy set",
            "control_statement": "Policies are approved and reviewed.",
            "nist_800_53": high_baseline_ids(exclude={"RA-5"}),
            "baseline": validate.baseline_label(high_baseline_ids(exclude={"RA-5"})),
            "iso_27001": [
                "A.5.1 through A.5.37",
                "A.6.1 through A.6.8",
                "A.7.1 through A.7.14",
                "A.8.1 through A.8.34",
            ],
            "soc2_tsc": validate.SOC2_CRITERIA[:],
            "vdr_ver_rules": None,
            "automation_approach": "Policy as code.",
            "evidence": "Git history",
            "frequency": "Annual",
            "owner": "GRC Lead",
            "automation_level": "Partially automated",
        },
        {
            "id": "VUL-01",
            "domain": "Vulnerability Management",
            "control": "Vulnerability detection",
            "control_statement": "Vulnerabilities are detected persistently.",
            "nist_800_53": ["RA-5"],
            "baseline": validate.baseline_label(["RA-5"]),
            "iso_27001": ["A.8.8"],
            "soc2_tsc": ["CC7.1"],
            "vdr_ver_rules": ["VDR-CSO-DET"],
            "automation_approach": "Scanner APIs push findings to ticketing.",
            "evidence": "Scan results",
            "frequency": "Continuous",
            "owner": "Vuln Mgmt",
            "automation_level": "Fully automated",
        },
    ]


def make_rules() -> list[dict]:
    return [
        {
            "rule_id": "VDR-CSO-DET",
            "rule": "Vulnerability detection",
            "obligation": "MUST",
            "what_it_requires": "Persistently and promptly detect vulnerabilities.",
            "timeframe": "Persistent",
            "unified_controls": ["VUL-01"],
        }
    ]


@pytest.fixture
def controls() -> list[dict]:
    return make_controls()


@pytest.fixture
def rules() -> list[dict]:
    return make_rules()


def test_valid_fixture_passes_every_check(controls, rules):
    assert validate.run_checks(controls, rules) == []


@pytest.mark.parametrize("name,check", validate.CHECKS, ids=[name for name, _ in validate.CHECKS])
def test_each_check_passes_on_valid_fixture(name, check, controls, rules):
    assert check(controls, rules) == []


def test_malformed_control_id_fails(controls, rules):
    controls[0]["id"] = "gov-1"
    assert validate.check_control_ids(controls, rules)


def test_duplicate_control_id_fails(controls, rules):
    controls[1]["id"] = controls[0]["id"]
    assert validate.check_control_ids(controls, rules)


def test_dropping_a_base_control_from_the_high_baseline_fails(controls, rules):
    controls[0]["nist_800_53"] = high_baseline_ids(exclude={"RA-5", "AC-8"})
    controls[0]["baseline"] = validate.baseline_label(controls[0]["nist_800_53"])
    errors = validate.check_nist_high_coverage(controls, rules)
    assert errors and "AC-8" in errors[0]


def test_dropping_an_enhancement_from_the_high_baseline_fails(controls, rules):
    controls[0]["nist_800_53"] = high_baseline_ids(exclude={"RA-5", "SI-4(22)"})
    controls[0]["baseline"] = validate.baseline_label(controls[0]["nist_800_53"])
    errors = validate.check_nist_high_coverage(controls, rules)
    assert errors and "SI-4(22)" in errors[0]


def test_high_baseline_sizes_match_the_published_profiles():
    assert len(validate.BASELINES["High"]) == 370
    assert validate.baseline_counts("High") == (188, 182)
    assert len(validate.BASELINES["Moderate"]) == 287
    assert len(validate.BASELINES["Low"]) == 149


def test_lower_baselines_are_subsets_of_higher_ones():
    assert validate.BASELINE_SETS["Low"] <= validate.BASELINE_SETS["Moderate"]
    assert validate.BASELINE_SETS["Moderate"] <= validate.BASELINE_SETS["High"]


def test_oscal_enhancement_ids_are_converted_to_control_map_form():
    assert validate.format_nist_id("ac-2") == "AC-2"
    assert validate.format_nist_id("si-4.22") == "SI-4(22)"


def test_every_family_minus_one_shorthand_is_expanded(controls, rules):
    found = validate.extract_nist_ids(["PL-1", "the -1 control of every family"])
    assert "AC-1" in found and "SR-1" in found
    assert len(found) == len(validate.BASELINE_FAMILIES)


def test_privacy_family_text_is_not_parsed_as_an_id():
    entries = ["PT family", "RA-8 (NIST privacy baseline, outside FedRAMP baselines)"]
    assert validate.extract_nist_ids(entries) == ["RA-8"]
    assert validate.baseline_label(entries) == "Privacy baseline"


def test_scoping_note_without_a_control_id_yields_nothing():
    assert validate.extract_nist_ids(["No direct control (cover in RA-3 scope)"]) == []


def test_nist_id_outside_the_high_baseline_fails(controls, rules):
    controls[1]["nist_800_53"] = ["RA-5", "RA-99"]
    assert validate.check_nist_ids_in_high_baseline(controls, rules)


def test_allow_listed_ids_outside_the_high_baseline_pass(controls, rules):
    controls[1]["nist_800_53"] = ["RA-5", "PM-9", "RA-8", "AC-2(7)"]
    controls[1]["baseline"] = validate.baseline_label(controls[1]["nist_800_53"])
    assert validate.check_nist_ids_in_high_baseline(controls, rules) == []


def test_baseline_column_drift_fails(controls, rules):
    controls[1]["baseline"] = "H only: RA-5"
    errors = validate.check_baseline_column(controls, rules)
    assert errors and "VUL-01" in errors[0]


def test_baseline_label_uses_the_published_format():
    assert validate.baseline_label(["AC-3", "AC-6"]) == "L/M/H; M/H: AC-6"
    assert validate.baseline_label(["CA-8", "CA-8(1)"]) == "H only: CA-8, CA-8(1)"
    assert validate.baseline_label(["SI-10"]) == "M/H"
    assert validate.baseline_label(["PM-9"]) == "Program (PM)"
    assert validate.baseline_label(["AC-2(7)"]) == "Not baselined: AC-2(7)"


def test_missing_iso_annex_a_control_fails(controls, rules):
    controls[0]["iso_27001"] = ["A.5.1 through A.5.36", "A.6.1 through A.6.8",
                                "A.7.1 through A.7.14", "A.8.1 through A.8.34"]
    errors = validate.check_iso_coverage(controls, rules)
    assert errors and "A.5.37" in errors[0]


def test_iso_range_is_expanded_not_treated_as_one_control(controls, rules):
    mapped = validate.expand_iso_references(["A.7.1 through A.7.14"])
    assert mapped == {f"A.7.{n}" for n in range(1, 15)}


def test_iso_reference_outside_annex_a_fails(controls, rules):
    controls[1]["iso_27001"] = ["A.9.1"]
    assert validate.check_iso_coverage(controls, rules)


def test_iso_clause_references_are_ignored(controls, rules):
    controls[1]["iso_27001"] = ["Cl. 6.1.2", "No direct control (cover in Cl. 6.1.2)"]
    assert validate.check_iso_coverage(controls, rules) == []


def test_missing_soc2_criterion_fails(controls, rules):
    controls[0]["soc2_tsc"] = [c for c in validate.SOC2_CRITERIA if c != "CC9.2"]
    controls[1]["soc2_tsc"] = ["CC7.1"]
    errors = validate.check_soc2_coverage(controls, rules)
    assert errors and "CC9.2" in errors[0]


def test_soc2_criterion_with_trailing_note_still_counts(controls, rules):
    assert validate.extract_soc2_criteria(["CC2.3 (plus description criteria)"]) == {"CC2.3"}


def test_rule_pointing_at_unknown_control_fails(controls, rules):
    rules[0]["unified_controls"] = ["VUL-99"]
    assert validate.check_vdr_ver_consistency(controls, rules)


def test_rule_without_any_control_fails(controls, rules):
    rules[0]["unified_controls"] = None
    assert validate.check_vdr_ver_consistency(controls, rules)


def test_control_citing_unknown_rule_fails(controls, rules):
    controls[1]["vdr_ver_rules"] = ["VDR-CSO-XXX"]
    assert validate.check_vdr_ver_consistency(controls, rules)


def test_unknown_automation_level_fails(controls, rules):
    controls[0]["automation_level"] = "Mostly automated"
    assert validate.check_automation_levels(controls, rules)


def test_summaries_count_controls_by_domain_and_automation_level(controls, rules):
    table = validate.domain_summary(controls)
    assert table.loc["Vulnerability Management", "Controls"] == 1
    assert table.loc["Vulnerability Management", "% fully automated"] == 100
    assert validate.automation_summary(controls) == {
        "Fully automated": 1,
        "Partially automated": 1,
        "Manual": 0,
    }


def test_real_data_passes_all_checks():
    real_controls, real_rules = validate.load_data()
    assert validate.run_checks(real_controls, real_rules) == []
    assert len(real_controls) == 71
    assert len(real_rules) == 41


def test_real_data_maps_the_entire_high_baseline():
    real_controls, _ = validate.load_data()
    for level in validate.BASELINE_LEVELS:
        mapped, total = validate.nist_coverage(real_controls, level)
        assert mapped == total, f"{level} baseline is not fully mapped"


def test_fixtures_are_independent_between_tests(controls):
    assert controls == make_controls()
    assert copy.deepcopy(controls) is not controls
