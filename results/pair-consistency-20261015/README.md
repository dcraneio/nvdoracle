# Internal consistency of the encoder+ranker on near-identical description pairs (2026-10-15)

How internally consistent the encoder+ranker is, measured 2026-10-15. Script:
analysis/model_pair_consistency.py (hash in the JSON); CPU, 359.6 s on the desktop, read-only on inputs. Pairs rebuilt exactly as
analysis/nvd_conflict_audit.py (TF-IDF 1-2 grams, min_df 2, sublinear, top-5 neighbours, cosine >= 0.95, same population): 28,929 pairs,
4,071 NVD-conflicting -- identical to results/conflict-audit-20261010. Unit: pairs. Model vectors: locked reranker pick (force-first
per-CVE file) and the gold encoder's out-of-fold pick (five gold fold runs). Agreement = identical vector on both sides of the pair.

| population | pairs | NVD | locked encoder+ranker | encoder alone (OOF) |
|---|---|---|---|---|
| all near-identical pairs | 28,929 | 85.93% | 89.14% | 88.72% |
| identical text (sim = 1.0) | 20,987 | 87.51% | 90.76% | 90.12% |
| pairs where NVD agreed | 24,858 | 100% | 96.32% | 95.27% |
| pairs where NVD conflicted | 4,071 | 0% | 45.30% | 48.71% |
| both sides answered at the 95% lines | 16,531 | 96.75% | 97.73% | 96.52% |
| both answered, NVD conflicting | 538 | 0% | 31.97% | 35.87% |

- On NVD's conflicting pairs the locked system gives one vector to both sides in 1,844 pairs (higher-scoring NVD side 912, lower 633,
  a third vector 299) and reproduces the split in 2,227.
- 2x2 over all pairs: NVD agree & model agree 23,944; both conflict 2,227; NVD agree & model conflict 914; NVD conflict & model agree 1,844.
- Disagreeing-metric counts, model vs NVD: PR 1,507 vs 1,926; I 1,001 vs 1,338; C 936 vs 1,214; A 745 vs 1,036; AV 499 vs 723;
  UI 424 vs 718; S 249 vs 356; AC 189 vs 384.
- Per-pair table (one row per pair, 28,929 rows) stays on the desktop at <working folder, not published>
  model_pair_consistency_pairs.jsonl.gz, sha256 b55d910a43231be185355448fa317d738b3dc52c380f02877960526d5fc211fb.

Acted on: the measurement. Not acted on: nothing changed in the reranker, labels or lines; no ruling asked for.
