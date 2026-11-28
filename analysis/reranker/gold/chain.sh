#!/bin/bash
# Gold reranker chain. Every stage runs through
# analysis/reranker/gold/stage_cache.py (an identical earlier run is restored instead of rerun); modules are this package's
# (repo root on PYTHONPATH):
#   secfacts  secfacts.py        one pass over the sections file -> RUNDIR/sections.secfacts.pkl
#   table     table.py           candidates and the 134 base columns -> RUNDIR/table/ (neighbours cached in NB_CACHE_DIR)
#   drift     drift.py           time-relative NVD-practice columns -> features_drift_one.npz
#   experts   experts.py         level-1 family experts (fit pools pinned per cpu_layout.py env) -> experts_l1_1000_*
#   kernel    kernel_classes.py  kernel bug classes -> kernel_cia_classes_gold*
#   specfeat  spec_features.py   family-specific columns -> features_drift_spec_one.npz
#   spec      spec_experts.py    kernel spec expert (pinned as experts) -> experts_spec_spec1_*
#   lines     analysis/reranker/rerank_thresholds.py   segment lines -> thresholds_gold*
#   vectors   pick_vectors.py    pick / runner-up vectors -> pick_vectors_*
#   compose   compose_oof.py     the scoring path's out-of-fold file -> oof_composed*
# Picker label: graded (metrics equal to NVD, 0-8; adopted 2026-10-25) unless RR_RANK_LABEL=exact (common.rank_labels).
# Arms: CHAIN_EXPERTS_ENV / CHAIN_SPEC_ENV (e.g. RR_DROP=file / RR_DROP_SPEC=file) reach only the experts / spec stages.
# Environment (defaults): RR_CACHE model cache ($NVDORACLE_DATA/cache/rerank-models), NB_CACHE_DIR neighbour cache
# ($NVDORACLE_DATA/cache/rerank-neighbours), RR_STAGE_CACHE stage cache ($NVDORACLE_DATA/cache/stages).
# Per-stage wall/CPU in RUNDIR/stage_times.txt; each stage's log in RUNDIR/<stage>.log. Ctrl+C stops the chain.
# Usage: analysis/reranker/gold/chain.sh RUNDIR
set -u
ROOT=$(cd "$(dirname "$0")/../../.." && pwd); G=$ROOT/analysis/reranker/gold
DATA=${NVDORACLE_DATA:-$ROOT/data}; WORK=${NVDORACLE_WORK:-$ROOT/work}  # data and run folders (analysis/paths.py)
export PYTHONPATH="$ROOT${NVDORACLE_PYTHONPATH:+:$NVDORACLE_PYTHONPATH}" OMP_NUM_THREADS=8 RR_JOBS=8 RR_PROCS=3
export RR_CACHE=${RR_CACHE:-$DATA/cache/rerank-models} RR_TREES=800 RR_BIG=3x8 RR_SMALL=3x8
NB=${NB_CACHE_DIR:-$DATA/cache/rerank-neighbours}
D=$DATA/derived; LAB=$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz; META=$D/meta-20260926.jsonl.gz; CNA=$D/cna-asof-nvd-20260928.jsonl.gz
SPLIT=$D/gold-20261014/split-gold-20261014.json; SEC=${NVDORACLE_SECTIONS:-$D/refs-sections-20261014-gold.jsonl.gz}  # sections file or corpus release folder
RUNS=""; RUNIN=""
for f in 0 1 2 3 4; do d=$WORK/runs/gold-20261014-fold$f; RUNS="$RUNS,$d"
  RUNIN="$RUNIN --in $d/manifest.json --in $d/cv_assignment.jsonl.gz --in $d/final/heldout_bf16/heldout_preds.jsonl.gz"; done; RUNS=${RUNS#,}
PIN=$(python3 $G/cpu_layout.py env | sed 's/^export //'); echo "fit layout: ${PIN:-none (3x8 unpinned)}"
mkdir -p "$1"; S=$(cd "$1" && pwd); SECF=$S/sections.secfacts.pkl; TT=$S/stage_times.txt
ST="python3 $G/stage_cache.py --code $G"
trap "echo interrupted; kill 0; exit 130" INT TERM
step() { local n=$1; shift; local t=$(date +%s); echo "$(date +%FT%T%z) >> $n"
  nice -n 5 /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@" > $S/$n.log 2>&1 || { echo "$(date +%FT%T%z) FAILED $n"; tail -5 $S/$n.log; exit 1; }
  echo "$(date +%FT%T%z) << $n $(( $(date +%s) - t )) s | $(grep -h 'stage cache' $S/$n.log)"; }
T0=$(date +%s)
step secfacts $ST --name secfacts --watch $S --exclude secfacts.log --in $SEC --out $SECF -- python3 $G/secfacts.py $SEC $SECF
step table    $ST --name table --watch $S --exclude table.log $RUNIN --in $LAB --in $META --in $CNA -- env NB_CACHE_DIR=$NB python3 $G/table.py $S/table "$RUNS" bf16 $SPLIT $SECF 2025 $LAB $META $CNA
step drift    $ST --name drift --watch $S --exclude drift.log -- python3 $G/drift.py $S/features_drift_one.npz $S/table/features_one.npz $S/table/candidates.npy $LAB $META $CNA
step experts  env $PIN ${CHAIN_EXPERTS_ENV:-} $ST --name experts --watch $S --exclude experts.log -- python3 $G/experts.py $S $S/features_drift_one.npz $S/table/candidates.npy $META $LAB l1_1000
step kernel   $ST --name kernel_classes --watch $S --exclude kernel.log -- python3 $G/kernel_classes.py $S/kernel_cia_classes_gold.json $LAB $META $SPLIT $SECF
step specfeat $ST --name spec_features --watch $S --exclude specfeat.log -- python3 $G/spec_features.py $S/features_drift_spec_one.npz $S/features_drift_one.npz $LAB $S/experts_l1_1000_cves.jsonl.gz $S/kernel_cia_classes_gold_cves.jsonl.gz $SECF $S/table/candidates.npy
step spec     env $PIN ${CHAIN_SPEC_ENV:-} $ST --name spec --watch $S --exclude spec.log -- python3 $G/spec_experts.py $S $S/features_drift_spec_one.npz $S/table/candidates.npy $META $LAB $S/experts_l1_1000_cves.jsonl.gz $S/global_stub_l1_1000_cves.jsonl.gz spec1 kernel
step lines    $ST --name lines --watch $S --exclude lines.log -- python3 $ROOT/analysis/reranker/rerank_thresholds.py $S/thresholds_gold.json $S/experts_l1_1000_cves.jsonl.gz $S/experts_spec_spec1_cves.jsonl.gz $S/global_stub_l1_1000_cves.jsonl.gz
step vectors  $ST --name pick_vectors --watch $S --exclude vectors.log -- python3 $G/pick_vectors.py $S/pick_vectors_cves.jsonl.gz $S/pick_vectors_check.json $S/experts_l1_1000_cves.jsonl.gz $S/experts_spec_spec1_cves.jsonl.gz $S/table/features_one.npz $S/table/candidates.npy
step compose  $ST --name compose_oof --watch $S --exclude compose.log -- python3 $G/compose_oof.py $S/oof_composed $LAB $S/features_drift_one.npz $S/experts_l1_1000_cves.jsonl.gz $S/experts_spec_spec1_cves.jsonl.gz $S/pick_vectors_cves.jsonl.gz
echo "$(date +%FT%T%z) CHAIN DONE total $(( $(date +%s) - T0 )) s"
