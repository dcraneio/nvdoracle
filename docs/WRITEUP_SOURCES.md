# Sources for docs/WRITEUP.md

The published file behind the numbers in each section of the writeup. Numbers that rest on working files of the study that are
not part of this repository (encoder run folders, intermediate scoring folders, working notes) are counted as not published.
Files copied in from the study's working folders are listed with their origin and sha256 in results/writeup-figures/inputs/ORIGINS.tsv
and results/writeup-sources/ORIGINS.tsv. Values in the JSON files are fractions (0.5888 for 58.88%).

## Abstract
- Training CVEs out of fold, encoder alone (65.07%), per metric: results/writeup/per_metric_curves.json
- Served vector out of fold (69.97%), 2025 lines on 2024 (50.72% at 95.14%), hard four (81.95-95.41%):
  results/writeup-figures/inputs/conf_oof.json
- Reference text worth to the encoder (5.58 points, 1,548 CVEs): not published (scoring-time run without sections, working file).
- 2026 test (58.88%; 24.40% at 90.52%): results/writeup/apply_gold2026.json
- NVD self-agreement (74.48% to 66.52%) and CNA vector kept (15.04% to 6.53%): results/writeup/era_check.json,
  results/writeup/consistency_ratio.json
- 2026 per metric, later scoring (77.60-89.68% at 92.47-94.94%): results/recency-20261025/conf_base.json
- Unscored CVEs (225,356): results/unscored-20261026/report.json

## 1.1 The problem
- Unscored CVEs published 2024-2026 (105,987, the sum of the 2024-2026 counts): results/unscored-20261026/report.json

## 3.1 The pull and the split
- results/ceiling-20260926/labels_meta.json
- results/ceiling-20260926/formula.json
- Other numbers in this section rest on working files of the study that are not published here.

## 3.2 NVD's agreement with itself
- results/conflict-audit-20261010
- results/pair-consistency-20261015
- Other numbers in this section rest on working files of the study that are not published here.

## 4 The reference corpus (and Appendix B)
- analysis/cve_tiers_inventory.py
- harness/train.py
- Other numbers in this section rest on working files of the study that are not published here.

## 4.4-4.5 From pages to encoder input; packing (and Appendix B)
- harness/refs/refs_sections.py
- harness/refs/cvss_scrub.py
- harness/cvss_leak.py
- harness/refs/clean_sections.py
- teacher/README.md
- teacher/clean_evidence.py
- teacher/boiler_model.py
- teacher/leak_audit.py
- results/stage4-20261025/datahost
- teacher/leak_scan.py
- results/stage1-20261025
- harness/refs/README.md
- references/prior-art-20261026
- references/prior-art-20261014
- Other numbers in this section rest on working files of the study that are not published here.

## 4.6, 6.3, 9.6, 10.2 Against published work
- references/prior-art-20261014
- Other numbers in this section rest on working files of the study that are not published here.

## 5.2 Stage 1: the encoder (and Appendix A.1, A.5)
- harness/train.py
- results/writeup/per_metric_curves.json
- results/writeup/shift_analysis.json
- results/writeup/ranklabel2026_compare.json
- Other numbers in this section rest on working files of the study that are not published here.

## 5.3-5.4 The reranker; determinism (and Appendix A.5, E.1)
- analysis/reranker/gold/common.py
- analysis/reranker/gold/pm_rows.py
- analysis/reranker/gold/pm_serve.py
- results/writeup/ranklabel_compare.json
- results/writeup/ranklabel2026_compare.json
- analysis/reranker/gold/cpu_layout.py
- analysis/reranker/gold/modelcache.py
- analysis/reranker/gold/README.md
- results/stage3-20261025
- Other numbers in this section rest on working files of the study that are not published here.

## 6 Results on the training CVEs (and Appendix A.2-A.4)
- results/writeup-sources/thresholds_gold.json
- results/writeup/shift_analysis.json
- results/writeup-sources/score2026_calendar.json, results/writeup-sources/score2026_recent.json
- analysis/reranker/gold/cpu_layout.py
- results/writeup/ranklabel2026_compare.json
- results/confidence-20261025
- results/recency-20261025
- analysis/reranker/gold/README.md
- results/structure-20261025
- results/writeup/per_metric_curves.json
- results/writeup/ranklabel_compare.json
- references/prior-art-20261026
- Other numbers in this section rest on working files of the study that are not published here.

## 7 Confidence and the answer lines
- Coverage at 85-99% (analysis/writeup/coverage_levels.py): results/writeup/coverage_levels.json
- analysis/reranker/gold/confidence.py
- results/writeup-figures/inputs/conf_oof.json
- results/recency-20261025/conf_base.json
- results/writeup/per_metric_curves.json
- analysis/risk_coverage.py
- results/risk-coverage-20261026
- Other numbers in this section rest on working files of the study that are not published here.

## 8.1 The 2026 test: the result of record
- results/writeup/apply_gold2026.json
- results/writeup-sources/score2026_recent.json
- results/writeup-sources/compare_window.json
- results/recency-20261025/conf_base.json
- results/writeup/shift_analysis.json
- results/writeup/per_metric_curves.json
- results/writeup/ranklabel2026_compare.json
- Other numbers in this section rest on working files of the study that are not published here.

## 8.2 Why 2026 is lower
- results/writeup/shift_analysis.json
- results/writeup/era_check.json
- results/writeup/consistency_ratio.json
- results/writeup/cvmap_consistency.log
- results/writeup-figures/inputs/cvmap_worstcase.json
- results/writeup-sources/score2026_calendar.json, results/writeup-sources/score2026_recent.json
- Other numbers in this section rest on working files of the study that are not published here.

## 9 What was tried on the remaining errors (and Appendix D)
- results/writeup-figures/inputs/reader_scores/
- references/prior-art-20261026
- references/prior-art-20261014
- Other numbers in this section rest on working files of the study that are not published here.

## 11 Scoring the rest of NVD
- results/unscored-20261026/report.json
- Other numbers in this section rest on working files of the study that are not published here.

## 12 Process and reproducibility (and Appendix E)
- harness/refs/README.md
- teacher/README.md
- analysis/reranker/gold/README.md
- tests/structure.py
- results/structure-20261025/report.txt
- results/stage1-20261025
- tests/compare_build.py
- results/unscored-20261026
- Recorded script hashes (7 of 36 current, 29 earlier versions): results/script-hashes/manifest.tsv
- Other numbers in this section rest on working files of the study that are not published here.

## 13 Open questions
- CVEs NVD scored after the pull (1,636): results/writeup-sources/nvd_recount_20261121.json
- Other numbers in this section rest on working files of the study that are not published here.
