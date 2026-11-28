# NVDOracle scored dataset (NVD pull of 2026-09-26)

One row per non-rejected CVE in the NVD pull of 2026-09-26 (379,973 rows): NVDOracle's CVSS v3.1 base vector for the CVE, its
score and severity, the system's confidence, and NVD's and the CNA's own vectors beside it. Built by `release/dataset/build.py`;
`manifest.json` holds the row counts, the input and output hashes and the build checks.

## Populations

| population | rows | system output |
|---|---|---|
| `training_oof` | 138,785 | NVD-scored through 2025; out-of-fold picks (each CVE scored by models that did not train on it) |
| `test_2026` | 14,833 | NVD first scored in 2026; held out, scored once |
| `unscored` | 225,356 | not scored by NVD in v3.1 as of the pull |
| `scored_no_pick` | 999 | NVD-scored CVEs outside the study's splits; no system output |

Checks (the build fails otherwise): exact-vector agreement with the study's NVD labels is 69.9687% on `training_oof` and 59.5294% on
`test_2026`, as published; 84,848 `unscored` CVEs (37.65%) are answered at the whole-vector 95% line, as in the whole-corpus report.

## Columns

Vectors are the eight base metrics without the `CVSS:` prefix (`AV:N/AC:L/...`).

- `id`, `population`, `snapshot` (2026-09-26), `published`, `last_modified`, `vuln_status` (as of the pull)
- `pick`, `pick_score`, `pick_severity`: the system's vector and its CVSS v3.1 score and severity
- `whole_conf`, `p_exact`: whole-vector confidence and its calibrated probability that the vector is exactly NVD's;
  `answered_95`: at or above the whole-vector 95% line for the CVE's source family and era
- `metric_prob_<M>`, `metric_answered_95_<M>` for AV, AC, PR, UI, S, C, I, A: per-metric probability and 95% line
- `text_sections`: reference sections the scoring read for the CVE (0 = description and NVD/CNA fields only)
- `nvd_label_study`: the NVD vector the study scored against (first v3.1 scoring, with the documented relabels; `training_oof` and
  `test_2026` only)
- `nvd_v31`, `nvd_v31_score`, `nvd_v31_severity`, `nvd_v30`: NVD's own vectors in the pull, where present
- `cna_vector`, `cna_version`, `cna_score`, `cna_severity`: the CNA's own vector (v3.1 entry first, else v3.0)
- `agree_nvd_<M>`, `agree_cna_<M>`: the pick's value equals that vector's value (empty when the vector is absent)

## Use

The 95% lines are one suggested operating point; any cut can be set on `p_exact`, `whole_conf` or `metric_prob_<M>` (the writeup,
section 7.3, gives coverage at 85-99% accuracy). Per metric, the 95% line is the suggested read. CVEs published or changed after
2026-09-26 are not included.
