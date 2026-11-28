# Teacher-training set (2026-10-10)

A new object, separate from the cleaned/tokenized section pipelines and the encoder/reranker work. Target set out in a
separate specification (not included).
Nothing here is a ruling.

| Piece | Status |
|---|---|
| `first_catalog.py` -> `first/catalog.jsonl` | Built. 421 citable FIRST v3.1 units: spec definitions and value tables (43), user-guide guidance, 11 scope examples and glossary (64), 8 rubric diagrams (transcribed, `first/rubrics_transcribed.json`), 29 worked examples (vulnerability, attack, 248 per-metric comments). All 31 example vectors recompute to FIRST's printed scores and match the independent 10-07 parser; every unit except the rubrics is checked present in its source PDF's text. |
| `record_check.py` | Built. Mechanical acceptance checks (quotes at offsets, rule ids exist and fit the metric, cited value definition matches the judgment, status/candidates/assumptions consistent, NVD stage after the blind judgment, relationship matches). "Facts preserve meaning" and "application justifies judgment" are review fields, counted as unreviewed until someone reviews them. `fixtures/constructed_records.jsonl` holds two constructed records (one deliberately broken). |
| Evidence packet builder (raw fetch stores -> per-CVE docs with ids, dates, offsets) | Not built: the raw stores are on the desktop and datahost. |
| Teacher pass, NVD comparison, split grouping | Not started; the teacher pass was never run. |

## Evidence build v1 (2026-10-10, datahost, 23 min CPU)

`build_evidence.py` -> `$NVDORACLE_DATA/teacher/evidence-v1/` (parse layer + bulk per-CVE sources, joined to raw fetch
indexes; decision of 2026-10-10). Counts, input/output hashes: `results/teacher-evidence-20261010/build_meta.json`.
`evidence_inventory.py` -> `inventory.json` (packet sizes per split, vector-printing documents). The smoke folder
`$NVDORACLE_DATA/teacher/smoke` is a 3,000-document test of the same script. `teacher_instructions.md` is a draft, unused.

## View (masked text the teacher and student see)

Decisions 2026-10-10: mask every printed CVSS vector and the CNA vector, and CVSS scores; same masked text for
teacher and student; originals stay in the evidence store. `mask_vectors.py` + `build_view.py` -> `$NVDORACLE_DATA/teacher/view-v3`
on datahost; `view_inventory.py` -> its inventory (residual prints, packet sizes, packets within character budgets).
History of v1-v3 in `results/teacher-view-20261010/README.txt`.

## Layered store, base layer (2026-10-11)

`store/build_base.py` -> `$NVDORACLE_DATA/teacher/store-v1/base/` on datahost (Parquet, zstd, 2.7 GB vs 3.4 GB gz source):
`docs/` (metadata, no text), `doc_blocks/` (doc_id, seq, start, end, bhash, gap), `blocks.parquet` (unique block text).
Blocks are paragraphs at blank lines, further cut at Index:/@@ -N/diff --git, edges stripped; offsets are into the
original document text, so quote offsets stay valid. `store/verify_base.py` rebuilds sampled documents byte-exact.
Built in 5 min (24 workers, 35 GB peak). Results and the DuckDB stats in `results/teacher-store-20261011/`.
Annotation layers (masking spans, furniture/usability flags, hunk relevance), attribution as block references, and
recipe rendering are next. `store/measure_blocks.py` was the first measuring pass; its single-threaded stats step was
too slow and was stopped, and the same numbers come from DuckDB over the store (`stats.sql`).

## Store layers, full corpus (2026-10-12)

`store/clean_layer.py` (sections before masking) -> `store/mask_layer.py` (masked texts cached per masker version) ->
`store/render.py` (packets_view / sections_view Parquet) -> `store/view_tools.py` (audit, inventory, compare, export).
Built for cleaner 313adb28 + masker 93bc8f0b and checked byte-identical to view v8; numbers in
`results/teacher-store-20261012/README.txt`. Query with DuckDB:
`SELECT * FROM read_parquet('$NVDORACLE_DATA/teacher/store-v1/view/313adb28-93bc8f0b/sections_view.parquet') WHERE cve = ...`

## Production rewrite of cleaner and masker (2026-10-12)

`clean_evidence.py` and `mask_vectors.py` rewritten for speed with output proven identical on the whole corpus (old versions
in `versions/`); full store rebuild with `store/chain_store.sh` (clean 145 s, mask 92 s, render 29 s, leak audit 171 s,
inventory 1 s on 46 workers). Store scripts stop cleanly on Ctrl+C or SIGTERM, also when detached. Record and proofs:
`results/teacher-store-prod-20261012/README.txt`. Current view:
`$NVDORACLE_DATA/teacher/store-v1/view/728043e4-98321dec/` (v8 plus the GitHub raw-file fix, `results/teacher-store-ghfix-20261012/`).

## One-chain rewrite (2026-10-25)

The teacher store chain, run from the repo; it is the
second half of `harness/refs/build_all.sh` and reads the corpus chain's `parsed-merged` line store .

```
MERGED_STORE=<parse-layer line store> teacher/store/chain_store.sh OUT_DIR   # datahost; deploy copy $NVDORACLE_WORK/repo
```

| Stage | Module |
|---|---|
| evidence | `build_evidence.py` (boilerplate model: `boiler_model.py`) |
| base, index | `store/build_base.py` (Rust block split + hash), `store/build_index.py` |
| clean | `store/clean_layer.py` (`clean_evidence.py`; folder `store/clean/<sha256[:8] of clean_evidence.py>`) |
| mask | `store/mask_layer.py` (`masker.py`: patterns from `mask_vectors.py`, Rust kernel; cache `store/mask/<masker key>`) |
| render | `store/render.py` (view `store/view/<clean key>-<masker key>`) |
| audit | `store/audit_layer.py` (`leak_audit.py` plus the strong scan classes of `leak_scan.py`, Rust kernel; cache `store/audit/<key>`) |
| inventory | `store/view_tools.py inventory` |

Rust crates (source in `store/rust/{blocksplit,leakscan,maskrs}`): built with maturin into the datahost venv. The installed wheels
were built 2026-10-25 from earlier crate folders, whose sources equal these except the maskrs Cargo.toml description line.
`leak_scan.py` also runs on its own (`python teacher/leak_scan.py VIEW_DIR NVD_STAGE2 OUT_DIR [THREADS] [--strong]`). Byte-exact
copies of the replaced files: `versions/` (see `versions/README.txt`).

Proof:
- Structure (`tests/structure.py`, entry `chain_store.sh`): PASS, 19 files, 3,925 lines, nothing outside the repo
  (`results/stage1-20261025/`); the earlier working chain had 28 files, 4,798 lines, 99 violations (`results/structure-20261025/`).
- New build 2026-10-25 21:05 vs the 16:32 build of the earlier code (`results/stage4-20261025/datahost/`): 27 of 27 items identical,
  audit cache included; no stage slower (evidence 134.65 -> 139.59 s, base 37.21 -> 38.30 s, clean 126.73 -> 128.43 s, mask 22.87 ->
  21.41 s, render 29.64 -> 27.35 s, audit 37.67 -> 38.19 s; all inside the 3 s / 5% tolerance).
- Standalone `leak_scan.py --strong` vs the earlier `leak_scan_r1.py` on the 16:32 view: counts identical, the same 3 sample rows
  (their order follows the row ids of a parallel table build; compared order-free); 132.93 s -> 144.46 s wall on one run each
  (SLOWER by the tolerance rule; the queries and Python are identical; not on any chain).

## Setting up a machine for the datahost chains (2026-10-25)

The corpus chain, the teacher store chain and the gold section cache (`harness/refs/build_all.sh`, `build_section_cache.py`) run
with the interpreter in `$NVDORACLE_WORK/venv` (`PY` overrides it). The venv exists because Ubuntu 24.04's system Python is marked
externally managed (PEP 668): pip refuses to install into it without `--break-system-packages`, and a venv keeps these packages
in the user's home without sudo and without touching the system Python. Datahost, as built (Ubuntu 24.04.5, Python 3.12.3):

1. System tools (apt, once, needs sudo): `pigz`, `zstd` (provides `pzstd`); `harness/refs/gzpipe.py` uses them for every compressed
   file.
2. Rust toolchain, per user, no sudo: rustup into `~/.cargo/bin` (datahost: rustc / cargo 1.99.1, stable).
3. The venv and its packages (datahost's versions):
   ```
   python3 -m venv $NVDORACLE_WORK/venv
   $NVDORACLE_WORK/venv/bin/pip install duckdb==1.5.5 pyarrow==26.0.0 orjson==3.13.0 google-re2==1.1.20251105 zstandard==0.25.0 \
       numpy==2.5.3 selectolax==0.4.12 pypdfium2==5.14.0 tokenizers==0.23.2 maturin==1.15.0
   ```
   (datahost's venv was made with `--without-pip`; either way works.)
4. The three Rust modules, built from this repo into the venv (each a few minutes):
   ```
   for c in blocksplit leakscan maskrs; do
     (cd teacher/store/rust/$c && PATH=$HOME/.cargo/bin:$PATH $NVDORACLE_WORK/venv/bin/maturin build --release &&
      $NVDORACLE_WORK/venv/bin/pip install --force-reinstall target/wheels/$c-*.whl)
   done
   ```
   The masker key (`teacher/masker.py key`) and the audit cache key hash the compiled modules, so a fresh build usually gets new
   cache folder names (`store/mask/<key>`, `store/view/<clean>-<masker>`, `store/audit/<key>`) and runs mask and audit cold once;
   the outputs do not depend on the build. Datahost's installed modules were built 2026-10-25 from earlier crate folders (sources
   identical to these except the maskrs `Cargo.toml` description line); they work as installed.
5. Inputs: the chains read under `$NVDORACLE_DATA` (`derived`, `refs`, `closeout-20261010`, `teacher/inputs`, `tokcache`, `cache`, and
   three earlier-run inputs given to the corpus chain as PREV_TIERS, CVE_SCOPE and ATTR_DIR) and
   `$NVDORACLE_WORK/refetch`; exact paths at the top of each chain script. These exist on datahost only.

The gold reranker (`analysis/reranker/gold/`) needs none of this: it runs on the system `python3` with the packages in
`requirements.txt`, installed with `pip --target` into a folder named by `NVDORACLE_PYTHONPATH` (also no sudo).
