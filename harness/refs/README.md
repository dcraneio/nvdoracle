# harness/refs: corpus consolidation chain (2026-10-25)

This folder also holds the fetch, refetch and closeout tools of 2026-10-08 to 10-12; this note covers only the production build
chain.

## Entry points (datahost; deploy copy `$NVDORACLE_WORK/repo`)

```
harness/refs/build_all.sh [CORPUS_DIR [TEACHER_DIR]]   # corpus chain, then the teacher chain on its output
harness/refs/closeout_rebuild.sh [CORPUS_DIR]          # corpus chain only
python harness/refs/build_section_cache.py OUT_DIR CAP SECTIONS_FILE ... [--from-cache DIR]   # gold section token cache
```

`build_all.sh`: merge base from the zstd cache (`cache_zst.sh`), corpus chain, then `teacher/store/chain_store.sh` with
`MERGED_STORE` = the corpus chain's `parsed-merged` line store (the teacher chain reads the corpus chain's output); after both succeed the corpus chain's two large intermediates are deleted. Stage timings: each chain's `timings.txt`
and `stage_times.txt`, and `TEACHER_DIR/build_all.txt`.

## Corpus chain stages (`closeout_rebuild.sh`)

| Stage | Module | Output |
|---|---|---|
| parse | `closeout_parse.py` (parsing rules: `refs_parse.py`, `refetch_common.py`) | `parsed-closeout.jsonl.zst` |
| merge | `merge_parsed.py` | `parsed-merged/` (line store, `linestore.py`) |
| builder | `refs_sections.py` (CVSS scrub rules and gates: `cvss_scrub.py`) | `sections.jsonl.zst`, `skips.jsonl.gz`, `sections.summary.json` |
| cleaner | `clean_sections.py` (appends new texts to the section token cache) | `sections-clean*.jsonl.gz` |
| group ids, tiers, outcomes | `closeout_group_ids.py`, `analysis/cve_tiers_inventory.py`, `analysis/refetch_outcome.py` | `tiers*.parquet/json`, `outcome*.json` |

Compressed files go through `gzpipe.py` (pzstd / pigz on all cores). Byte-exact copies of the replaced repo files:
`harness/refs/versions/`, `harness/versions/`.

## Proof

- Structure (`tests/structure.py`, entries `build_all.sh`, `build_section_cache.py`): PASS, 34 files, 5,546 lines, nothing outside
  the repo (`results/stage2-20261025/`); the earlier working chain had 42 files, 6,273 lines, 33 outside the repo
  (`results/structure-20261025/`).
- New `build_all` (2026-10-25 21:05) vs the 16:32 build of the earlier code (`results/stage4-20261025/datahost/`): corpus 23 of 23
  items identical, teacher 27 of 27 identical; no stage slower by the rule in `tests/compare_build.py` (corpus parse 35 -> 33.22 s,
  merge 89 -> 88.14 s, builder 190 -> 188.79 s, cleaner 113 -> 110.58 s; corpus chain 449 -> 441 s, teacher chain 409 -> 413 s,
  whole build 858 -> 854 s, from each run's `build_all.txt`).
- Gold section cache, the earlier `build_cache3.py` vs `build_section_cache.py`: 7 of 7 items identical; 64.47 s -> 59.61 s wall.
