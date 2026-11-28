#!/bin/bash
# Fetch-closeout consolidation rebuild (same stages, inputs and
# outputs as closeout_rebuild5.sh of 2026-10-25). Stages, all from this repository (repo root on PYTHONPATH):
#   parse    harness/refs/closeout_parse.py      every usable closeout document + attribution rows -> parsed-closeout.jsonl.zst
#   merge    harness/refs/merge_parsed.py        base parse layer + closeout rows -> parsed-merged (line store)
#   builder  harness/refs/refs_sections.py       per-CVE sections -> sections.jsonl.zst, skips.jsonl.gz, sections.summary.json
#   cleaner  harness/refs/clean_sections.py      -> sections-clean*.jsonl.gz (appends new texts to the section token cache)
#   group ids, then tiers (3 in parallel: analysis/cve_tiers_inventory.py) and outcomes (2: analysis/refetch_outcome.py)
# Output: $1 (default $NVDORACLE_DATA/corpus/closeout-rebuild-<MMDD_HHMM>). Required inputs from earlier runs: PREV_TIERS (the previous
# rebuild's tiers.parquet), CVE_SCOPE (the CVE scope file, cve_scope.jsonl.gz) and ATTR_DIR (the attribution rows folder). Token cache: $CLEAN_CACHE (default the production
# cache). PARSED_FROM=DIR reuses DIR's parse output (proof runs). MERGE_BASE overrides the merge's base file (e.g. the zstd copy
# from cache_zst.sh). Per-stage seconds (and wall / CPU) in timings.txt. Ctrl+C / kill stops the whole chain.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd); export PYTHONPATH="$ROOT"; Q=$ROOT/harness/refs; A=$ROOT/analysis
DATA=${NVDORACLE_DATA:-$ROOT/data}; WORK=${NVDORACLE_WORK:-$ROOT/work}  # data and run folders (analysis/paths.py)
PY=${PY:-$WORK/venv/bin/python}; RF=$WORK/refetch; D=$DATA/derived; C=$DATA/closeout-20261010
LAB=$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz; SPL=$D/split-era-20260927.json; PAIRS=$D/refs-inventory-pairs.parquet
OLD=$D/cve-tiers-20261008-rev10-lfapijs-clean.parquet; FL=$RF/fetch_limited_cves.json
PREV=${PREV_TIERS:?set PREV_TIERS to the tiers.parquet of the previous rebuild}
SCOPE=${CVE_SCOPE:?set CVE_SCOPE to the CVE scope file (cve_scope.jsonl.gz)}
ATTR=${ATTR_DIR:?set ATTR_DIR to the attribution rows folder}
CACHE=${CLEAN_CACHE:-$DATA/tokcache/sections-modernbert-large}
trap 'echo "$(date) consolidation rebuild interrupted"; kill 0; exit 130' INT TERM
W=${1:-$DATA/corpus/closeout-rebuild-$(date +%m%d_%H%M)}; mkdir -p $W; T=$W/timings.txt
step() { echo "$(date +%FT%T%z) $1" | tee -a $T; }
stamp() { local s=$1; shift; local t=$(date +%s); /usr/bin/time -f "$s wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $W/stage_times.txt "$@"; local rc=$?; echo "$(date +%FT%T%z) << $s $(( $(date +%s) - t )) s rc=$rc" | tee -a $T; return $rc; }
step "parse -> $W"
if [ -n "${PARSED_FROM:-}" ]; then  # proof runs only: reuse a parse output
  { pigz -dc $PARSED_FROM/parsed-closeout.jsonl.gz | pzstd -q -p $(nproc) -${ZSTD_LEVEL:-6} -c > $W/parsed-closeout.jsonl.zst && \
    cp $PARSED_FROM/parsed-closeout.jsonl.gz.cve_extra.jsonl $W/parsed-closeout.jsonl.zst.cve_extra.jsonl && \
    cp $PARSED_FROM/parsed-closeout.jsonl.gz.summary.json $W/parsed-closeout.jsonl.zst.summary.json; } && step "parse reused from $PARSED_FROM (re-compressed as zstd)" || { step "FAILED parse copy"; exit 1; }
else
stamp parse $PY $Q/closeout_parse.py $W/parsed-closeout.jsonl.zst $DATA/refs/20261009-unparsed \
    $ATTR \
    $DATA/refs/20261009-refetch=$RF/worklist-20261009.jsonl \
    $DATA/refs/20261010-closeout-labeled=$C/worklist-closeout-labeled.jsonl \
    $DATA/refs/20261010-closeout-backlog=$C/worklist-closeout-backlog.jsonl \
    $DATA/refs/20261012-legacy=$DATA/refs/20261012-legacy/worklist-legacy-cut.jsonl \
    $DATA/refs/20261012-retry=$DATA/refs/20261012-retry/worklist-retry.jsonl > $W/parse.log 2>&1 || { step "FAILED parse"; exit 1; }
fi
stamp merge $PY $Q/merge_parsed.py ${MERGE_BASE:-$D/refs-parsed-20261008-lfapi-js.jsonl.gz} $W/parsed-closeout.jsonl.zst $W/parsed-merged $W/merge_summary.json \
    $W/parsed-closeout.jsonl.zst.cve_extra.jsonl > $W/merge.log 2>&1 || { step "FAILED merge"; exit 1; }
SEC_IN=$W/parsed-merged SEC_OUT=$W/sections.jsonl.zst SEC_SKIP=$W/skips.jsonl.gz SEC_WORKERS=40 stamp builder nice $PY $Q/refs_sections.py > $W/builder.log 2>&1 || { step "FAILED builder"; exit 1; }
CLEAN_WORKERS=40 stamp cleaner nice $PY $Q/clean_sections.py $W/sections-clean --sections $W/sections.jsonl.zst --cache $CACHE > $W/cleaner.log 2>&1 || { step "FAILED cleaner"; exit 1; }
step "group id lists (backlog, legacy)"
$PY $Q/closeout_group_ids.py $C/backlog_refs.jsonl.gz $SCOPE $W > $W/group_ids.log 2>&1 || { step "FAILED group ids"; exit 1; }
t=$(date +%s)
$PY $A/cve_tiers_inventory.py $W/tiers.parquet $W/tiers.json $W/sections-clean.jsonl.gz $LAB $SPL $PAIRS > $W/tiers.log 2>&1 & p1=$!
$PY $A/cve_tiers_inventory.py $W/tiers-backlog.parquet $W/tiers-backlog.json $W/sections-clean.jsonl.gz $W/backlog-ids.jsonl.gz $W/backlog-split.json $PAIRS > $W/tiers-backlog.log 2>&1 & p2=$!
$PY $A/cve_tiers_inventory.py $W/tiers-legacy.parquet $W/tiers-legacy.json $W/sections-clean.jsonl.gz $W/legacy-ids.jsonl.gz $W/legacy-split.json $PAIRS > $W/tiers-legacy.log 2>&1 & p3=$!
wait $p1 && wait $p2 && wait $p3 || { step "FAILED tiers"; exit 1; }
echo "$(date +%FT%T%z) << tiers (3 in parallel) $(( $(date +%s) - t )) s" | tee -a $T
t=$(date +%s)
$PY $A/refetch_outcome.py $W/outcome.json $OLD $W/tiers.parquet $FL "consolidation rebuild 2026-10-13 vs 10-08" > $W/outcome.log 2>&1 & p1=$!
$PY $A/refetch_outcome.py $W/outcome-vs-1010.json $PREV $W/tiers.parquet $FL "consolidation rebuild 2026-10-13 vs 10-10 15:30" > $W/outcome-vs-1010.log 2>&1 & p2=$!
wait $p1 && wait $p2 || { step "FAILED outcome"; exit 1; }
echo "$(date +%FT%T%z) << outcomes (2 in parallel) $(( $(date +%s) - t )) s" | tee -a $T
step "done: $W"
