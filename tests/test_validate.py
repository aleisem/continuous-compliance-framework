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


def make_controls() -> list[dict]:
    """Two controls that together satisfy every coverage check."""
    return [
        {
            "id": "GOV-01",
            "domain": "Governance & Policy",
            "control": "Policy set",
            "control_statement": "Policies are approved and reviewed.",
            "nist_800_53": ["PL-1"],
            "baseline": "L/M/H",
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
            "baseline": "L/M/H",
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
    assert len(real_controls) == 66
    assert len(real_rules) == 41


def test_fixtures_are_independent_between_tests(controls):
    assert controls == make_controls()
    assert copy.deepcopy(controls) is not controls
