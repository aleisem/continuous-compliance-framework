# Methodology

How this unified control framework was built, how to read it, and what to watch for before using it in a real program.

## Purpose

Each row in the control map is one unified control. Test it once and collect evidence once, and it counts toward NIST SP 800-53 Rev 5, ISO/IEC 27001:2022, and SOC 2 Type II. FedRAMP's 2026 Vulnerability Detection and Response (VDR) and Vulnerability Evaluation and Reporting (VER) rules are mapped the same way.

The NIST scope is the SP 800-53B **High** baseline, the level this framework targets and the foundation of FedRAMP High. All 370 items in that baseline (188 base controls and 182 enhancements) map to at least one of the 71 unified controls, as do all 287 Moderate items and all 149 Low items, since those baselines are subsets of High.

## How to read the control map

- **NIST 800-53 Rev 5** IDs are what a FedRAMP Rev 5 assessment tests. The **Baseline (NIST 800-53B)** column is computed from the official NIST OSCAL baseline profiles in [`reference/nist-800-53b/`](../reference/nist-800-53b/), and `scripts/validate.py` fails if it drifts from them. `L/M/H` means the row's base controls are in the Low, Moderate, and High baselines; `M/H: AC-6` and `H only: CA-8, CA-8(1)` name the IDs that only enter higher up; `Program (PM)` means a PM control, which is required for a FedRAMP authorization package but is not part of the Low/Moderate/High security control baselines; `Not baselined: AC-2(7)` means the ID is in NIST SP 800-53 but no baseline selects it.
- **ISO 27001:2022**: `A.x.x` is an Annex A control (93 in total) and `Cl.` is an ISMS clause (4 to 10). Every one of the 93 Annex A controls is mapped at least once. Physical security is written in the source as the range "A.7.1 through A.7.14"; the validators expand that range before checking coverage.
- **SOC 2**: the 2017 Trust Services Criteria with the 2022 points of focus. Security (CC1 to CC9), Availability (A1), and Confidentiality (C1) are fully covered. Privacy is represented by one unified control without claiming the Privacy category.
- **FedRAMP VDR / VER**: rule IDs from FedRAMP's 2026 consolidated rules. The VDR & VER rules data lists all 41 rules with the controls that meet each, plus the PAIN scale and remediation timeframes.
- **Automation level** is one of Fully automated, Partially automated, or Manual. Every control also names an automation approach and the evidence artifact to collect.

## How the mapping was built

1. Start from the NIST SP 800-53B High baseline as the densest security control set, then fold in ISO/IEC 27001:2022 Annex A and the in-scope SOC 2 criteria so each unified control can satisfy all three where the intent overlaps.
2. Add FedRAMP's 2026 VDR and VER obligations as first-class mappings on the vulnerability and reporting controls, rather than as a separate register that drifts from the control map.
3. Prefer machine-generated evidence (cloud APIs, IdP exports, scanner results, CI/CD attestations, ticketing) so control health can be measured between audits.
4. Keep the mapping many-to-many. One unified control can cite several NIST, ISO, SOC 2, and VDR/VER identifiers; one identifier can appear on several unified controls.

## Validation

`scripts/validate.py` (and the CI workflow) checks on every change that:

- control IDs are unique and match `^[A-Z]{2,3}-\d{2}$`
- all 370 controls and enhancements in the NIST SP 800-53B High baseline are mapped at least once, and Low (149) and Moderate (287) coverage is reported alongside it
- every cited NIST ID is in the High baseline, apart from an allow-list of identifiers that sit outside it on purpose: PM controls, PT controls, RA-8, and AC-2(7). Anything else is treated as a typo
- the Baseline column matches what the NIST profiles say, so it cannot drift
- all 93 ISO/IEC 27001:2022 Annex A controls are mapped at least once
- every in-scope SOC 2 criterion (CC1.1–CC9.2, A1.1–A1.3, C1.1–C1.2) is mapped at least once
- every VDR/VER rule maps to an existing control ID, and every VDR/VER ID cited in the control map exists in the rules table
- automation level uses the allowed vocabulary

## Caveats

- Baselines follow NIST SP 800-53B. FedRAMP High adds its own controls and parameter values on top of NIST High, so check against the official FedRAMP Rev 5 High baseline before writing an SSP. Covering NIST High is not the same as satisfying FedRAMP High.
- Cross-framework mappings are many-to-many and partly judgment. For audit-grade work, check against NIST's published 800-53 to ISO 27001 mapping and the AICPA's TSC mappings.
- VDR and VER are required under CISA BOD 26-04, with certification from Dec 7, 2026 and a grace period to Mar 7, 2027. FedRAMP's pages do not label which class each timeframe variant applies to, so confirm the class before quoting a number.
- This is not legal or audit advice. It is not affiliated with or endorsed by FedRAMP, NIST, ISO, or the AICPA.
- Official ISO and AICPA control text is not reproduced here. Use the published standards for authoritative wording.

## Sources

- [FedRAMP Vulnerability Detection and Response](https://www.fedramp.gov/2026/reference/vulnerability-detection-and-response/)
- [FedRAMP Vulnerability Evaluation and Reporting](https://www.fedramp.gov/2026/reference/vulnerability-evaluation-and-reporting/)
- NIST SP 800-53 Rev 5 and SP 800-53B, via the [NIST OSCAL baseline profiles](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5/json) vendored in [`reference/nist-800-53b/`](../reference/nist-800-53b/)
- ISO/IEC 27001:2022 Annex A
- AICPA 2017 Trust Services Criteria (2022 points of focus)
