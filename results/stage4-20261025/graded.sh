#!/bin/bash
# Stage 4 addendum, desktop (2026-10-25): the package after the graded-label default and
# the pm-r1 run went in, compared with the other session's adopted outputs.
#   1. chain.sh (graded default) vs cvmapq ranklabel-20261025/chain. Model cache seeded (hard links) from the stage-4 run's cache, so the
#      binary models (unchanged by the label) load as hits and only the graded pickers are fitted, as in the reference run; neighbour cache
#      seeded likewise; fresh stage cache.
#   2. serve.py fit on the reference chain's outputs vs ranklabel-20261025/serve-gold-graded, empty model cache (every model fitted).
#   3. pm_rerank.py vs factor-20261018/pm-r1, on the inputs the stored run used.
# Pinned layout from cpu_layout.py env for the fits (thread count does not change outputs).
set -u
R=$HOME/nvdoracle/repo; G=$R/analysis/reranker/gold; S=$(date +%m%d_%H%M); X=$HOME<working folder, not published>; S4=$HOME<working folder, not published>
RL=$HOME<working folder, not published>; O=$R/results/stage4-20261025/graded; mkdir -p $O $X/cache; TT=$X/timings.txt
D=$NVDORACLE_DATA/derived; LAB=$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz; META=$D/meta-20260926.jsonl.gz; CNA=$D/cna-asof-nvd-20260928.jsonl.gz
SPLIT=$D/gold-20261014/split-gold-20261014.json; SC=$HOME<working folder, not published>; RU=$HOME/nvdoracle/runs
trap "echo interrupted; kill 0; exit 130" INT TERM
cp -al $S4/cache/rerank-models $X/cache/rerank-models; cp -a $S4/cache/nb_cache $X/cache/nb_cache
export RR_STAGE_CACHE=$X/cache/stages RR_CACHE=$X/cache/rerank-models NB_CACHE_DIR=$X/cache/nb_cache
tm() { local n=$1; shift; echo "$(date +%FT%T%z) >> $n" | tee -a $TT; /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@" || echo "FAILED $n" | tee -a $TT; }
tm chain bash $G/chain.sh $X/chain > $X/chain.log 2>&1
export PYTHONPATH=$R:$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm
PIN=$(python3 $G/cpu_layout.py env | sed 's/^export //')
mkdir -p $X/fit-cache
tm serve_fit env $PIN RR_CACHE=$X/fit-cache python3 $G/serve.py fit $X/serve-fit $LAB $META $CNA $RL/chain/sections.secfacts.pkl $SPLIT $RL/chain/features_drift_one.npz \
  $RL/chain/features_drift_spec_one.npz $RL/chain/table/candidates.npy $RL/chain/experts_l1_1000_cves.jsonl.gz $RL/chain/thresholds_gold_cves.jsonl.gz $RL/chain/kernel_cia_classes_gold_cves.jsonl.gz 2025 > $X/serve_fit.log 2>&1
tm pm_rerank env $PIN python3 $G/pm_rerank.py $X/pm-r1 $LAB $META $CNA $SC/speed-20261024/proof-r1/chain-r3/sections.secfacts.pkl $SPLIT \
  $SC/gold-rerank-20261014/experts_l1_1000_cves.jsonl.gz $SC/gold-test-20261015/kernel_cia_classes_test_cves.jsonl.gz $RU/gold-20261014-fold0,$RU/gold-20261014-fold1,$RU/gold-20261014-fold2,$RU/gold-20261014-fold3,$RU/gold-20261014-fold4 \
  bf16 $RU/gold-20261014-test/final/best_fp32/val_preds.jsonl.gz $SC/serve-20261016/oof_gold_cves.jsonl.gz $SC/serve-20261016/score2026_calendar_cves.jsonl.gz 2025 > $X/pm_rerank.log 2>&1
echo "$(date +%FT%T%z) RUNS DONE" | tee -a $TT
CB="python3 $R/tests/compare_build.py"
$CB compare --checks $R/tests/compare/ranker_chain.json --ref $RL/chain --cand $X/chain --map $RL/chain=$X/chain --out $O/compare_chain.json > $O/compare_chain.log 2>&1; grep -v ^MATCH $O/compare_chain.log
$CB compare --checks $R/tests/compare/ranker_serve_fit.json --ref $RL/serve-gold-graded --cand $X/serve-fit --map $RL/serve-gold-graded=$X/serve-fit --out $O/compare_serve_fit.json > $O/compare_serve_fit.log 2>&1; grep -v ^MATCH $O/compare_serve_fit.log
$CB compare --checks $R/tests/compare/pm_rerank.json --ref $SC/factor-20261018/pm-r1 --cand $X/pm-r1 --out $O/compare_pm_rerank.json > $O/compare_pm_rerank.log 2>&1; grep -v ^MATCH $O/compare_pm_rerank.log
cp $TT $X/chain.log $X/serve_fit.log $X/pm_rerank.log $O/
echo "$(date +%T) GRADED DONE"
