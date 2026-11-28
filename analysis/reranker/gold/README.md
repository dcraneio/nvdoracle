# Gold reranker package (2026-10-25)

The gold reranker chain, its scoring path and the per-metric reranker, as one package run from the repo (repo root on PYTHONPATH).

## Entry points

```
analysis/reranker/gold/chain.sh RUNDIR                       # the chain: secfacts, table, drift, experts, kernel classes,
                                                             # spec features, spec experts, lines, pick vectors, composed OOF
analysis/reranker/gold/score.sh PREDS OUTDIR [X] [GOLD_MODELDIR] [PM_MODELDIR] [SECTIONS] [CONF_LINES] [LABELS] [META] [CNA]   # scoring
python analysis/reranker/gold/unscored.py build|check ...    # label-style and CNA inputs for the CVEs NVD has not scored (v3.1)
python analysis/reranker/gold/serve.py fit ...               # refit the gold scoring models from a chain run
python analysis/reranker/gold/pm_serve.py fit ...            # refit the per-metric scoring models
python analysis/reranker/gold/pm_rerank.py ...               # pm-r1: per-metric out-of-fold and 2026 run with evaluation
python analysis/reranker/gold/confidence.py fit ...          # refit the confidence lines (score.sh's confidence stage applies them)
python analysis/reranker/gold/cpu_layout.py show|env|selftest
```

Each module's docstring gives its inputs, outputs and rules. Every chain and scoring stage runs through `stage_cache.py`
(every stage is cached); the key covers the stage's own scripts and the package modules they import, directly or
through each other (import closure), the command, input file
contents (minus the `--out` files a stage writes), the RR_* settings and package versions. A stage whose package imports cannot be
resolved statically keys on every module.

## Modules

| Module | What it does |
|---|---|
| `common.py` | metrics and values, candidate and window settings, family router and expert pools, LightGBM settings, picker label, 95% line, CVE folds, readers |
| `features.py` | the 134 base columns; the table and the scorer build candidate rows with the same function |
| `secfacts.py` | one pass over the sections file; every reader takes its facts from `*.secfacts.pkl` |
| `table.py`, `drift.py`, `kernel_classes.py`, `spec_features.py` | table and feature stages |
| `experts.py`, `spec_experts.py`, `modelcache.py`, `cpu_layout.py` | expert fits, the model cache shared by every fitter, pinned fit pools |
| `pick_vectors.py`, `compose_oof.py` | pick vectors and the scoring path's out-of-fold file |
| `serve.py`, `pm_rows.py`, `pm_serve.py`, `pm_rerank.py` | gold fit/score, per-metric rows (`save_rows`: the per-metric probability rows file), per-metric fit/score/arbitration, the pm-r1 run (also writes `pm_rows_oof.npz`, `pm_rows_test.npz`) |
| `unscored.py` | inputs for CVEs without an NVD v3.1 vector, from the NVD pull (training description rule, CNA vector as of the pull, NVD v3.0 where present); meta from `analysis/extract_metadata.py` |
| `confidence.py` | whole-vector and per-metric confidence, their 95% lines and the calibrated whole-vector probability `p_exact`: `fit` on the out-of-fold files, `apply` in score.sh |

The lines stage is `analysis/reranker/rerank_thresholds.py` (unchanged). The repo's older `rerank_drift_features.py`,
`rerank_spec_features.py` and `analysis/kernel_cia_classes.py` stay for the 10-10 locked pipeline; the gold versions read
different inputs (the table's `candidates.npy`, `*.secfacts.pkl`).

## Settings

- Picker label: graded (metrics equal to NVD, 0-8) by default; `RR_RANK_LABEL=exact` for the exact label. The binary confidence model always trains on the exact label.
- Scoring models: `$NVDORACLE_DATA/models/gold-serve-20261025-graded`, `$NVDORACLE_DATA/models/pm-serve-20261018-warm`
- Fit layout: `cpu_layout.py env` (measured profile on the desktop's Ryzen 9 5900X: pinned 4x6 with SMT).
- Caches: `RR_CACHE` `$NVDORACLE_DATA/cache/rerank-models`, `NB_CACHE_DIR` `$NVDORACLE_DATA/cache/rerank-neighbours`,
  `RR_STAGE_CACHE` `$NVDORACLE_DATA/cache/stages`. Defaults.
- Confidence: whole-vector confidence = the gold raw confidence x the pm-r1 probability of each served metric value; per-metric confidence = the pm-r1 probability of the served value. 95% lines by family x era (`common.ERAS`:
  <=2019, 2020-2022, 2023+; a segment with under 1,000 out-of-fold CVEs takes its family's line, then the global line). Lines: `$NVDORACLE_DATA/models/confidence-20261025-graded/lines.json` (`confidence.py fit` on the graded chain's
  composed out-of-fold file and the pm-r1 out-of-fold rows). `p_exact`: the whole-vector confidence mapped to the out-of-fold exact rate
  (isotonic, same segments and fallbacks; Default), in the same file.
- pm-r1 recency weighting: `RR_PM_HALFLIFE=H` (years) in `pm_rerank.py`; unset by default (unweighted).

## Proof

Accepted output differences from the earlier working chain (two record fields): `kernel_cia_classes_gold.json` `inputs` no longer
lists an empty placeholder file (the picks input is now `--picks`, optional); `pick_vectors_check.json` no longer has
`pick_mismatch` / `runner_mismatch`.

- Structure (`tests/structure.py`, entries `chain.sh`, `score.sh`, `pm_rerank.py`): PASS, 21 files, 2,879 lines, nothing outside
  the repo (`results/stage3-20261025/report_v2.txt`); the earlier working chain had 18 files, 3,533 lines, 17 outside the repo, 64
  violations (`results/structure-20261025/`).
- Exact-label chain, cold, vs the 2026-10-25 16:57 baseline (`results/stage4-20261025/desktop/`): 23 of 25 items identical, the two
  others are the two accepted differences (below); scoring 8 of 8 identical. Wall: chain 1,273.40 s -> 1,232.38 s, scoring 52.31 s ->
  48.78 s; no stage slower (`timing.json`).
- Graded default vs the adopted graded chain (cvmapq `ranklabel-20261025/chain`, 2026-10-25; `results/stage4-20261025/graded/`):
  23 of 25 items identical, the two others the accepted differences; chain 682.92 s wall with the binary models as cache hits
  (the reference run: 691 s, also with the binary models as cache hits).
- `serve.py fit` on the reference chain's outputs, empty model cache, vs the adopted models (`ranklabel-20261025/serve-gold-graded`,
  copied to `$NVDORACLE_DATA/models/gold-serve-20261025-graded`): 61 of 61 items identical (all 58 model files byte-identical,
  state, TF-IDF pool, fit record); 276.43 s wall.
- `pm_rerank.py` vs the stored pm-r1: 3 of 3 items identical; 376.58 s wall (pinned `r1pp`:
  404 s).
- Confidence (`results/confidence-20261025/`): structure PASS, 21 files, 2,967 lines; `pm_rerank.py`
  3 of 3 identical to pm-r1 plus the two rows files, 370.10 s; `confidence.py fit` 5.27 s; `score.sh` on 2026 49.23 s, every CVE
  output identical to the adopted serve2026 (the two summary differences are the `model_dir` paths, now under
  `$NVDORACLE_DATA/models/`); `conf.json` equal to the earlier result: whole vector 3,943 of 14,833 answered (26.58%) at 90.95%,
  PR 77.60% at 94.94%, C 81.63% at 92.91%, I 84.82% at 92.47%, A 89.68% at 93.84%.
- Unscored inputs and the kernel stage (`results/unscored-20261026/`): the description rule reproduces 141,512 of
  141,512 scored training descriptions; current CNA vector equals the as-of-scoring one on 33,423 of 34,085 scored CVEs (CISA 2,053 of
  2,120); `kernel_classes.py classify` reproduces the 2026 classes (2,650 of 2,650); `score.sh` with the kernel stage on 2026: every CVE
  output identical to serve2026, `conf.json` unchanged.
- Calibration and recency (`results/recency-20261025/`): structure PASS; with calibration added the lines
  are unchanged and the 2026 counts equal the above; 2026 `p_exact` mean 62.98% vs exact 59.53% (Brier 0.1744). `RR_PM_HALFLIFE=2`:
  368.19 s; 2026 whole vector 3,885 answered (26.19%) at 90.84%, exact 59.60% vs 59.53% (+11 CVEs).
