# NIST SP 800-53B baseline profiles (OSCAL)

Vendored copies of the official NIST OSCAL baseline profiles for NIST SP 800-53
Rev 5. `scripts/validate.py` and `scripts/build.py` read these files, so
baseline membership and coverage come from NIST's own published content instead
of a hand-maintained list.

Retrieved **2026-12-17** from the NIST `oscal-content` repository:

| File | Source URL |
|---|---|
| `NIST_SP-800-53_rev5_LOW-baseline_profile.json` | https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline_profile.json |
| `NIST_SP-800-53_rev5_MODERATE-baseline_profile.json` | https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json |
| `NIST_SP-800-53_rev5_HIGH-baseline_profile.json` | https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline_profile.json |

The files are unmodified. Each profile selects its controls with a single
`profile.imports[0].include-controls[0].with-ids` list, where `ac-2` is a base
control and `ac-2.1` is enhancement AC-2(1).

Baseline sizes in these files:

| Baseline | Base controls | Enhancements | Total |
|---|---|---|---|
| Low | 131 | 18 | 149 |
| Moderate | 177 | 110 | 287 |
| High | 188 | 182 | 370 |

Low is a subset of Moderate, and Moderate is a subset of High.

These are the NIST SP 800-53B baselines. FedRAMP tailors them: FedRAMP High adds
its own controls and parameter values on top of NIST High, so check the official
FedRAMP Rev 5 High baseline before using any of this in an SSP.

To refresh, re-download each URL into this folder, update the retrieval date
above, then run `python scripts/validate.py` and `python scripts/build.py`.
