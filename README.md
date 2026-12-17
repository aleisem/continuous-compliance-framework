# continuous-compliance-framework

A unified control framework that tests once across NIST SP 800-53 Rev 5, ISO/IEC 27001:2022, and SOC 2 Type II, plus FedRAMP's 2026 VDR and VER rules.

Maps every control and enhancement in the NIST SP 800-53B High baseline (370 in total, the foundation of FedRAMP High) to a unified control, and CI fails if one goes missing. FedRAMP High adds its own controls and parameters on top of NIST High, so check against the official FedRAMP Rev 5 High baseline before using this in an SSP.

[![Validate](https://github.com/aleisem/continuous-compliance-framework/actions/workflows/validate.yml/badge.svg)](https://github.com/aleisem/continuous-compliance-framework/actions/workflows/validate.yml)
[![License: MIT AND CC-BY-4.0](https://img.shields.io/badge/License-MIT%20AND%20CC--BY--4.0-blue.svg)](LICENSE)

## Why this exists

- Teams pursuing FedRAMP, ISO 27001, and SOC 2 at once often keep three control sets, three evidence requests, and three audit calendars. This framework consolidates them into 71 unified controls, each tested once with evidence reused across all three.
- Built for continuous compliance: every control names an automation approach and machine-generated evidence, so control health can be measured between audits instead of reconstructed before them.
- Aligned to FedRAMP's 2026 Vulnerability Detection and Response (VDR) and Vulnerability Evaluation and Reporting (VER) rules, so remediation is driven by exploitability, internet reachability, and potential agency impact rather than flat severity SLAs.
- Validated, not asserted: CI checks on every change that all 370 controls and enhancements in the NIST 800-53 High baseline, all 93 ISO Annex A controls, every SOC 2 Security, Availability, and Confidentiality criterion, and all 41 VDR and VER rules stay mapped.
- Tool-neutral: works with any GRC platform, scanner, or ticketing system.

## How evidence becomes compliance outputs

```mermaid
flowchart LR
  subgraph sources [Evidence sources]
    Cloud[Cloud APIs]
    IdP[Identity provider]
    Scan[Scanners]
    CICD[CI/CD]
    Tickets[Ticketing]
  end

  sources --> Unified[71 unified controls]

  Unified --> FedRAMP[NIST 800-53 Rev 5 High baseline]
  Unified --> ISO[ISO/IEC 27001:2022]
  Unified --> SOC2[SOC 2 Type II]
  Unified --> VDRVER[FedRAMP VDR / VER]
```

## Domains

<!-- begin generated domain table -->

| Domain | Controls | Fully automated | Partially automated | Manual | % fully automated |
|---|---|---|---|---|---|
| [Governance & Policy](docs/domains/governance-policy.md) | 5 | 0 | 4 | 1 | 0% |
| [Risk Management](docs/domains/risk-management.md) | 4 | 2 | 1 | 1 | 50% |
| [Asset Management](docs/domains/asset-management.md) | 4 | 1 | 3 | 0 | 25% |
| [Identity & Access](docs/domains/identity-access.md) | 10 | 8 | 2 | 0 | 80% |
| [Configuration & Change](docs/domains/configuration-change.md) | 4 | 4 | 0 | 0 | 100% |
| [Vulnerability Management](docs/domains/vulnerability-management.md) | 8 | 5 | 3 | 0 | 62% |
| [Logging & Monitoring](docs/domains/logging-monitoring.md) | 3 | 3 | 0 | 0 | 100% |
| [Incident Response](docs/domains/incident-response.md) | 3 | 0 | 3 | 0 | 0% |
| [Continuity & Recovery](docs/domains/continuity-recovery.md) | 4 | 2 | 2 | 0 | 50% |
| [Data Protection & Crypto](docs/domains/data-protection-crypto.md) | 5 | 3 | 2 | 0 | 60% |
| [Network Security](docs/domains/network-security.md) | 2 | 2 | 0 | 0 | 100% |
| [Secure Development](docs/domains/secure-development.md) | 5 | 3 | 2 | 0 | 60% |
| [Third-Party & Supply Chain](docs/domains/third-party-supply-chain.md) | 3 | 1 | 2 | 0 | 33% |
| [People Security](docs/domains/people-security.md) | 3 | 1 | 2 | 0 | 33% |
| [Physical Security](docs/domains/physical-security.md) | 1 | 0 | 1 | 0 | 0% |
| [Maintenance](docs/domains/maintenance.md) | 2 | 1 | 1 | 0 | 50% |
| [Compliance & Monitoring](docs/domains/compliance-monitoring.md) | 4 | 1 | 3 | 0 | 25% |
| [Privacy](docs/domains/privacy.md) | 1 | 0 | 1 | 0 | 0% |
| **Total** | **71** | **37** | **32** | **2** | **52%** |

<!-- end generated domain table -->

## Example control: VUL-05

**Vulnerability evaluation and PAIN rating** — Vulnerability Management · Partially automated

Each finding is evaluated soon after detection for likely exploitability, internet reachability, and false positives, then given a Potential Agency Impact (PAIN) rating from N0 to N5. Exploitation is assumed automatable unless shown otherwise, and affected resources are grouped.

| Field | Value |
|---|---|
| NIST 800-53 Rev 5 | RA-3, RA-5, SI-2 |
| Baseline (NIST 800-53B) | L/M/H |
| ISO 27001:2022 | A.8.8, Cl. 6.1.2 |
| SOC 2 TSC | CC3.2, CC7.1 |
| FedRAMP VDR / VER | VER-EVA-ELX, VER-EVA-EIR, VER-EVA-EPA, VER-EVA-AIA, VER-EVA-GRV, VER-EVA-EFP, VER-EVA-EFA, VER-TFR-EVU |
| Automation approach | Enrichment pipeline adds KEV status, exploit prediction scores, and internet exposure from CSPM attack paths, then proposes a PAIN rating that an analyst confirms. |
| Evidence | Evaluation record per finding with timestamps and PAIN history |
| Frequency | Within 2 to 7 days of detection, by class |
| Owner | Vuln Mgmt |

Full domain page: [Vulnerability Management](docs/domains/vulnerability-management.md#vul-05).

## How to use

| Artifact | Use it for |
|---|---|
| [`data/controls.csv`](data/controls.csv) / [`data/controls.json`](data/controls.json) | Machine-readable control map (JSON splits mapping cells into arrays) |
| [`data/vdr-ver-rules.csv`](data/vdr-ver-rules.csv) / [`data/vdr-ver-rules.json`](data/vdr-ver-rules.json) | All 41 FedRAMP VDR and VER rules |
| [`dist/unified-control-framework.xlsx`](dist/unified-control-framework.xlsx) | Sanitized workbook rebuilt from `data/` (Control map, VDR & VER rules, About) |
| [`docs/`](docs/) | Methodology, crosswalks, and per-domain pages |
| [`reference/nist-800-53b/`](reference/nist-800-53b/) | Official NIST OSCAL baseline profiles the validators and crosswalk read |
| `scripts/extract.py` | One-time import into `data/`. The framework is maintained in a working spreadsheet that also holds personal notes, so that file isn't published. Everything that makes up the framework is here: the data in `data/`, and `dist/unified-control-framework.xlsx`, a complete workbook rebuilt from that data. |
| `scripts/validate.py` | Coverage and integrity checks (exit non-zero on failure) |
| `scripts/build.py` | Regenerate `docs/` and `dist/` from `data/` |

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/validate.py
pytest
python scripts/build.py
```

## Caveats

- Baselines follow NIST SP 800-53B, so check against the official FedRAMP Rev 5 High baseline, which adds controls and parameters of its own.
- Mappings are many-to-many and partly judgment.
- FedRAMP's VDR timeframe variants aren't labeled by class on the source page.
- Not legal or audit advice. Not affiliated with or endorsed by FedRAMP, NIST, ISO, or the AICPA.

## Sources

- [FedRAMP Vulnerability Detection and Response](https://www.fedramp.gov/2026/reference/vulnerability-detection-and-response/)
- [FedRAMP Vulnerability Evaluation and Reporting](https://www.fedramp.gov/2026/reference/vulnerability-evaluation-and-reporting/)
- NIST SP 800-53 Rev 5 and SP 800-53B, via the [NIST OSCAL baseline profiles](https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5/json) vendored in [`reference/nist-800-53b/`](reference/nist-800-53b/)
- ISO/IEC 27001:2022
- AICPA 2017 Trust Services Criteria (2022 points of focus)

## About the author

Built by **Aleise McGowan, PhD, CISSP**, a GRC automation and security compliance practitioner who has supported multiple compliance programs. [LinkedIn](https://www.linkedin.com/in/aleisemcgowan/)

## License

Dual license:

- **MIT** ([`LICENSE`](LICENSE)) for everything under `scripts/`, `tests/`, and `.github/`
- **CC BY 4.0** ([`LICENSE-CONTENT`](LICENSE-CONTENT)) for the framework content in `data/`, `docs/`, and `dist/`

Copyright (c) 2026 Aleise McGowan.
