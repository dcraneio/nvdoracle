# NVDOracle

Recreating NVD's CVSS v3.1 judgment from public text: a ModernBERT-large encoder reads each CVE's description, its CNA's vector and
the text of its fetched references, and a LightGBM reranker turns the encoder's per-metric probabilities into one vector with a
confidence. The short paper is `docs/PAPER.md`. The full technical report, with the method, results and every tried-and-dropped
variant, is `docs/WRITEUP.md`; the file behind each number, where published, is in `docs/WRITEUP_SOURCES.md`.

## Results at a glance

Answered = the share of CVEs whose confidence clears the 95% line; accuracy is agreement with NVD's vector on those CVEs. Lines set
only on CVEs NVD scored through 2024 and applied to the 23,204 it scored in 2025 (report 7.2), and the 14,833 CVEs NVD first scored
in 2026, held out (report 8.1):

| | Answered | Accuracy on answered |
|---|---|---|
| AV, AC, UI, S, 2025 | 99.25-99.90% | 98.02-98.25% |
| PR, C, I, A, 2025 | 81.95-95.41% | 95.06-97.18% |
| Whole vector, 2025 | 50.72% | 95.14% |
| AV, AC, UI, S, 2026 (later scoring) | 98.25-99.90% | 95.24-96.55% |
| PR, C, I, A, 2026 (later scoring) | 77.60-89.68% | 92.47-94.94% |
| Whole vector, 2026 (scored once) | 24.40% | 90.52% |

- Out of fold over all 138,785 training CVEs, the vector equals NVD's on 69.97% of CVEs and each metric on 89.12-97.86% (report 6.1).
- 2026 is lower: about half the drop is a changed mix of CVEs, and NVD's own scoring moved (its agreement with itself on similar
  text fell from 74.48% to 66.52%; it kept the CNA's whole vector for 6.53% of CVEs against 15.04%) (report 8.2).
- Fetched reference text is worth 5.58 points of exact vector to the encoder (report 5.2).
- No reader, rule or signal tried beat the system on the rows where it is unsure (report 9).
- For the 225,356 CVEs NVD has not scored, each metric is answered for 86.62-99.84% and the whole vector for 37.65%; their accuracy
  cannot be measured (report 11). The scores and confidences are in the release files.
- Suggested use: the per-metric 95% line, or a line of your own from the per-CVE confidences (coverage from 85% to 99%, report 7.3).

## Layout

```
nvdoracle/    the inference command line (python -m nvdoracle): prepare, predict and score new CVEs; CPU sizing
harness/      encoder training and scoring (train.py), its container image and launcher, the NVD pull (nvd_fetch.py),
              and refs/: the corpus consolidation chain (parse, merge, section builder, cleaner, tiers)
teacher/      the masked teacher-store chain (evidence, base, clean, mask, render, audit, inventory) and its Rust modules
analysis/     reranker/gold/: the reranker chain, scoring, per-metric reranker and confidence;
              writeup/ and the top-level scripts: the analyses behind the writeup's headline figures
configs/      gold encoder run configs and fold/stage files; the configs for scoring CVEs NVD has not scored
tests/        structure check and build comparison, with their check lists
results/      outputs of the writeup analyses, the figures and their inputs (writeup-figures/, writeup-sources/), and the rebuild proofs
docs/         the short paper, the full report (WRITEUP.md), its sources list and the reference list (cached-paper manifests under references/)
```

## Setup

Linux only. The scoring stages start their workers with `fork`, which Windows does not have; on Windows, run the repo under WSL2. Runs under WSL2 have not been compared against the Linux outputs quoted below.

Python 3.12 with the packages in `requirements.txt` (the encoder harness instead runs in the image pinned in `harness/launch.sh`;
the reference and teacher builders use the venv in `teacher/README.md`). Run everything from the repo root with the root on
`PYTHONPATH`; the shell chains set that themselves and append `NVDORACLE_PYTHONPATH` when packages live in a separate folder.

| Variable | Holds | Default when unset |
|---|---|---|
| `NVDORACLE_DATA` | inputs, derived files, caches, models (`derived/`, `models/`, `tokcache/`, `cache/`, `nvd/`) | `<repo>/data` |
| `NVDORACLE_WORK` | encoder runs (`runs/`) | `<repo>/work` |
| `HF_HOME` | the ModernBERT-large snapshot the configs name | `~/.cache/huggingface` |

`NVDORACLE_SECTIONS` points the ranker chain and scoring at the corpus release folder (`release/corpus/`) instead of the
sections file; they read the same facts from it. Encoder configs write these as `${NVDORACLE_DATA}`, `${NVDORACLE_WORK}` and `${HF_HOME}`; `harness/train.py` fills them in when it
loads a config. The chains read fixed file names under `$NVDORACLE_DATA/derived` and `$NVDORACLE_DATA/models` (listed at the top of
each script). The analysis scripts take every input as an argument (usage line at the top of each).

## Scoring new CVEs (`python -m nvdoracle`)

One command line runs the inference stages; run it from the repo root (or with the root on `PYTHONPATH`). For CVEs NVD has not
scored, from the description and the NVD/CNA fields alone:

```
python3 harness/nvd_fetch.py fetch PULL && python3 harness/nvd_fetch.py verify PULL     # NVD_API_KEY in the environment
python -m nvdoracle prepare PULL --run RUN                                             # RUN/inputs: labels, CNA lines, metadata
python -m nvdoracle predict --run RUN [--weights W] [--gpus 0,1]                       # RUN/preds.jsonl.gz (GPU, Docker)
python -m nvdoracle score --run RUN --no-text                                          # RUN/score: picks, confidence, answers
```

`prepare` takes every CVE in the pull that NVD has not scored with CVSS v3.1 (`analysis/reranker/gold/unscored.py build` and
`analysis/extract_metadata.py`). `predict` writes a score-only, description-only encoder config (every prepared CVE as val, no
training rows, no reference sections) and runs `harness/train.py --score-only` in the pinned training image (`harness/launch.sh`);
weights default to `$NVDORACLE_DATA/models/encoder-gold-20261014-full.safetensors`. Checked end to end on the frozen 2026-09-26 pull
(`results/chain-proof-20261123/`): `prepare` gives the same label, CNA and metadata rows as the inputs of the whole-corpus scoring
(225,356 CVEs), and `predict` + `score --no-text` on the 14,833 CVEs of 2026 give the same predictions, picks and confidence, row for
row, as the earlier no-text run (encoder exact 54.6889%, final 56.4552%, 3,240 answered at 88.95%).

All forms of `score`:

```
python -m nvdoracle [--cpus N] score --run DIR [--sections RELEASE_DIR | --no-text] [--models DIR]
python -m nvdoracle [--cpus N] score --preds P --labels L --meta M --cna C --out DIR ...
python -m nvdoracle [--cpus N] system
```

`score` takes encoder predictions and the label, metadata and CNA files of the CVEs being scored, and writes the reranker's picks
(`arb_cves.jsonl.gz`) and the whole-vector and per-metric confidence with the 95% answers (`conf_cves.jsonl.gz`, summary in
`conf.json`); `run.json` records the settings and each step's time. Models come from `--models` (default `$NVDORACLE_DATA/models`),
reference text from the corpus release folder (`--sections`, else `$NVDORACLE_SECTIONS`, else
`$NVDORACLE_DATA/release/corpus-20261014-gold`). It runs the steps of `analysis/reranker/gold/score.sh` and gives the same output
byte for byte (checked on the 14,833 CVEs of 2026 at 24 and at 8 CPUs).

`--cpus N` keeps the run on N of the CPUs it may use (whole cores, one cache domain at a time); without it the run uses all of them.
Worker and thread counts follow from that set and do not change any output; `system` prints what a run would use (`nvdoracle/cpus.py`).

`--no-text` scores from the description and the NVD/CNA fields alone, without the reference corpus. Measured on the 14,833 CVEs of
2026 (bf16 encoder, no text for both the encoder and the reranker): final pick exact 56.4552% (59.5834% with the corpus); the
95%-line answers cover 3,240 CVEs (21.84%) at 88.95% precision (3,939, 26.56%, at 90.96% with the corpus). The confidence lines
were fit with text and are not refit for `--no-text`.

## Release files

On Zenodo: https://doi.org/10.5281/zenodo.24732829 (cite with `CITATION.cff`).

| File | Contents | Unzip into |
|---|---|---|
| `nvdoracle-models-v1.zip` (2.6 GB) | `models/`: encoder weights, gold and per-metric reranker models, confidence lines | `$NVDORACLE_DATA` |
| `nvdoracle-corpus-20261014-gold.zip` (181 MB) | `release/corpus-20261014-gold/`: the reference corpus release (`release/corpus/CARD.md`) | `$NVDORACLE_DATA` |
| `nvdoracle-scored-20260926.zip` (31 MB) | the scored dataset, `scored.parquet` (`release/dataset/CARD.md`) | anywhere |

`SHA256SUMS` covers the zips; `PACKAGE.json` lists every file inside each zip with its sha256 (`release/package.py`). The reranker
models are Python pickles: load them only from this record. Checked from the packaged files alone: `predict` + `score --no-text` on
the 14,833 CVEs of 2026 give the same predictions, picks and confidence as the chain proof (`results/release-v1-20261123/`).

## Full text and retraining (not supported in this release)

The supported path for new CVEs is description-only (above). The pieces for more are here, but not wired together:

- **Full-text scoring of new CVEs.** `score --sections FILE` accepts a sections file in the builder's output format. There is no
  published path from fetched pages to that file for new CVEs: the fetcher is not published; the parse step
  (`harness/refs/refs_parse.py`, `closeout_parse.py`) reads the study's own fetch-store layout; the section builder and cleaner
  (`refs_sections.py`, `clean_sections.py`) and the token cache (`build_section_cache.py`) are published, the near-duplicate step the
  gold encoder config reads (`dedup_sections.py`) is not; and `predict` runs description-only.
- **Retraining.** `harness/train.py` with the configs in `configs/gold/` is the training harness. It needs the release's cleaned labels,
  splits and CNA-as-of files, and for the gold encoder the sections file, its token cache and duplicate list. The reranker chain is
  `analysis/reranker/gold/chain.sh` (see its README).

## Inputs

Three sources: the **NVD pull** (anyone can rebuild it with `harness/nvd_fetch.py` and an API key); the **release** (derived files,
encoder and reranker outputs and models from this study, not yet published); and the **reference corpus** (the text fetched from
each CVE's references, and the sections built from it), which is **not public**.

| Entry point | NVD pull | Release | Reference corpus |
|---|---|---|---|
| `harness/nvd_fetch.py` | builds it | | |
| `analysis/extract_labels.py`, `extract_metadata.py` | yes | | |
| `analysis/ceiling.py`, `references.py` | yes (labels from it) | | |
| `harness/train.py` with `configs/gold/` | | cleaned labels, splits, CNA-as-of, metadata | sections and their duplicate list |
| `analysis/reranker/gold/chain.sh` | | cleaned labels, gold split, CNA-as-of, metadata, the five fold runs, the corpus release | sections file, or the release in its place |
| `python -m nvdoracle prepare` | yes | | |
| `python -m nvdoracle predict` | | encoder weights | |
| `python -m nvdoracle score` | | encoder predictions, gold and per-metric models, confidence lines, labels, metadata, CNA-as-of, the corpus release (none with `--no-text`) | |
| `analysis/reranker/gold/score.sh` | | encoder predictions, gold and per-metric models, confidence lines, labels, metadata, CNA-as-of, the corpus release | sections file, or the release in its place |
| `analysis/reranker/gold/unscored.py build` | yes | | |
| `analysis/reranker/gold/unscored.py check` | yes | cleaned labels, CNA-as-of | |
| `configs/unscored/make_inputs.py` | the unscored files `unscored.py build` writes | gold test split | |
| `harness/refs/`, `teacher/` chains | | | the fetch stores (they build the corpus) |
| `analysis/writeup/era_check.py`, `consistency_ratio.py` | | cleaned labels, metadata, CNA-as-of; reranker out-of-fold and 2026 files | |
| `analysis/model_pair_consistency.py`, `nvd_conflict_audit.py` | | cleaned labels, metadata, CNA-as-of, split; locked picks and fold runs (pair consistency) | |
| `analysis/nvd_conflict_refs.py`, `nvd_conflict_resolve.py` | | the audit's units file | sections |
| `analysis/writeup/shift_analysis.py` | | cleaned labels, metadata, CNA-as-of, splits, reranker files, encoder predictions, CISA KEV list | sections (counts and lengths) |
| `analysis/writeup/cvmap_*.py` | | NVD's CVMAP reports as cached, CNA-as-of, encoder and reranker files | |
| other `analysis/writeup/` scripts, `analysis/risk_coverage.py` | | encoder runs, reranker chain and scoring outputs, models | |

## Chains

| Chain | Host | Entry | Record |
|---|---|---|---|
| corpus consolidation, then teacher store | data host | `harness/refs/build_all.sh` | `harness/refs/README.md`, `teacher/README.md` |
| gold section token cache | data host | `harness/refs/build_section_cache.py` | `harness/refs/README.md` |
| gold reranker chain, scoring, per-metric reranker | GPU host (CPU only) | `analysis/reranker/gold/chain.sh`, `score.sh`, `pm_rerank.py` | `analysis/reranker/gold/README.md` |

## Checks (`tests/`)

- `structure.py trace|check|report`: traces an entry point's whole chain without running it and fails on code outside the repo,
  version-suffixed files, path edits, loading by path, exec/eval, reading source as data, hash asserts, monkey-patching or
  unresolved references.
- `compare_build.py compare|timing`: a reference run against a candidate run, item by item from a check list in `tests/compare/`
  (every reference file must be covered), and per-stage wall/CPU (slower = more than max(3 s, 5%) over the reference).
- `analysis/comment_only_check.py`: a changed script differs from the previous commit only in comments and docstrings (AST equality
  for Python); `analysis/script_hashes.py`: the script hashes recorded in `results/` matched to the published scripts
  (`results/script-hashes/manifest.tsv`: current, comment-only, changed, or an earlier version from before the repository rewrite).
- `analysis/writeup/paper_numbers.py`: every number in `docs/PAPER.md` and in "Results at a glance" above appears in the full report
  (`results/writeup/paper_numbers.json`). It checks that each number exists in the report, not the context it is used in.
- Results of the 2026-10-25 rewrite: `results/structure-20261025/` (the earlier working chains), `results/stage1-20261025/` to
  `results/stage4-20261025/`.

## NVD pull

`python3 harness/nvd_fetch.py fetch DIR` (resumable) and `verify DIR`. The NVD API key is read from the environment variable
`NVD_API_KEY`, or from a file named by `NVD_ENV` holding a line `NVD_API_KEY=...`; the pull refuses to run without a key.

## License

The code is licensed under the Apache License, Version 2.0 (`LICENSE`); redistributions carry the attribution in `NOTICE`.
The reference corpus release has its own per-source licenses (`release/corpus/CARD.md`).

## Authorship

The code, analyses and documentation in this repository were written by Claude (Anthropic) under the author's direction; the
study's design, scope and decisions are the author's.
