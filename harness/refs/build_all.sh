#!/bin/bash
# Corpus chain -> teacher chain, end to end (the teacher chain reads the corpus chain's output).
# All stages from this repository:
#   1. merge base from the zstd cache (harness/refs/cache_zst.sh; rebuilt only when the source file changes)
#   2. corpus chain: harness/refs/closeout_rebuild.sh -> $W (parse, merge to the parsed-merged line store, builder, cleaner, tiers, outcomes)
#   3. teacher chain: teacher/store/chain_store.sh -> $T with MERGED_STORE=$W/parsed-merged, the corpus chain's own output
#   4. after both succeed, the corpus chain's intermediates are deleted: parsed-closeout.jsonl.zst and sections.jsonl.zst (their small
#      summary/extra JSON files stay). parsed-merged stays: it is the corpus layer's product and the teacher's recorded input.
# Usage: harness/refs/build_all.sh [CORPUS_DIR [TEACHER_DIR]]   defaults: $NVDORACLE_DATA/corpus/closeout-rebuild-<MMDD_HHMM>,
#        $NVDORACLE_DATA/teacher/fresh-<MMDD_HHMM>. Stage timings in each chain's timings.txt and in TEACHER_DIR/build_all.txt.
# Ctrl+C stops everything.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd); S=$(date +%m%d_%H%M)
DATA=${NVDORACLE_DATA:-$ROOT/data}; WORK=${NVDORACLE_WORK:-$ROOT/work}  # data and run folders (analysis/paths.py)
W=${1:-$DATA/corpus/closeout-rebuild-$S}; T=${2:-$DATA/teacher/fresh-$S}; mkdir -p "$T"; L=$T/build_all.txt
trap 'echo "$(date) build_all interrupted"; kill 0; exit 130' INT TERM
st() { local n=$1; shift; local t=$(date +%s); "$@"; local rc=$?; echo "$(date +%FT%T%z) << $n $(( $(date +%s) - t )) s rc=$rc" | tee -a "$L"; return $rc; }
echo "$(date +%FT%T%z) corpus $W teacher $T" | tee -a "$L"
t=$(date +%s); B=$(bash "$ROOT/harness/refs/cache_zst.sh" $DATA/derived/refs-parsed-20261008-lfapi-js.jsonl.gz) || { echo "FAILED merge-base cache" | tee -a "$L"; exit 1; }
echo "$(date +%FT%T%z) << merge_base_cache $(( $(date +%s) - t )) s ($B)" | tee -a "$L"
MERGE_BASE=$B st corpus bash "$ROOT/harness/refs/closeout_rebuild.sh" "$W" > "$T/corpus_chain.log" 2>&1 || { echo "FAILED corpus chain" | tee -a "$L"; exit 1; }
grep -q "done: $W" "$W/timings.txt" || { echo "FAILED corpus chain (no done line)" | tee -a "$L"; exit 1; }
MERGED_STORE=$W/parsed-merged st teacher bash "$ROOT/teacher/store/chain_store.sh" "$T" > "$T/teacher_chain.log" 2>&1 || { echo "FAILED teacher chain" | tee -a "$L"; exit 1; }
grep -q " done " "$T/timings.txt" || { echo "FAILED teacher chain (no done line)" | tee -a "$L"; exit 1; }
rm -f "$W/parsed-closeout.jsonl.zst" "$W/sections.jsonl.zst" && echo "intermediates removed from $W" | tee -a "$L"
echo "$(date +%FT%T%z) BUILD_ALL DONE" | tee -a "$L"
