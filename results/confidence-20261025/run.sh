#!/bin/bash
# Adopted confidence into the gold package, desktop (2026-10-25). Steps:
#   1. pm_rerank.py on the stored pm-r1 run's inputs (as results/stage4-20261025/graded.sh) -> its outputs compared with
#      <working folder, not published> factor-20261018/pm-r1 (tests/compare/pm_rerank.json), plus the new pm_rows_oof.npz / pm_rows_test.npz.
#   2. confidence.py fit on the package chain's out-of-fold file and step 1's rows -> $NVDORACLE_DATA/models/confidence-20261025-graded/.
#   3. score.sh on the 2026 set -> compared with the adopted 2026 serve output (cvmapq ranklabel-20261025/serve2026,
#      tests/compare/ranker_score.json), conf.json printed.
#   4. score.sh again into the same folder: every stage must be a stage cache hit.
set -u
R=$HOME/nvdoracle/repo; G=$R/analysis/reranker/gold; S=$(date +%m%d_%H%M); X=$HOME<working folder, not published>; O=$R/results/confidence-20261025
mkdir -p $X $O; TT=$X/timings.txt
D=$NVDORACLE_DATA/derived; LAB=$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz; META=$D/meta-20260926.jsonl.gz; CNA=$D/cna-asof-nvd-20260928.jsonl.gz
SPLIT=$D/gold-20261014/split-gold-20261014.json; SC=$HOME<working folder, not published>; RU=$HOME/nvdoracle/runs; RL=$HOME<working folder, not published>
CM=$NVDORACLE_DATA/models/confidence-20261025-graded
trap "trap - INT TERM; echo interrupted; kill 0; exit 130" INT TERM
tm() { local n=$1; shift; echo "$(date +%FT%T%z) >> $n" | tee -a $TT; /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@" || { echo "FAILED $n" | tee -a $TT; exit 1; }; }
export PYTHONPATH=$R:$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm
PIN=$(python3 $G/cpu_layout.py env | sed 's/^export //')
tm pm_rerank env $PIN python3 $G/pm_rerank.py $X/pm-r1 $LAB $META $CNA $SC/speed-20261024/proof-r1/chain-r3/sections.secfacts.pkl $SPLIT \
  $SC/gold-rerank-20261014/experts_l1_1000_cves.jsonl.gz $SC/gold-test-20261015/kernel_cia_classes_test_cves.jsonl.gz $RU/gold-20261014-fold0,$RU/gold-20261014-fold1,$RU/gold-20261014-fold2,$RU/gold-20261014-fold3,$RU/gold-20261014-fold4 \
  bf16 $RU/gold-20261014-test/final/best_fp32/val_preds.jsonl.gz $SC/serve-20261016/oof_gold_cves.jsonl.gz $SC/serve-20261016/score2026_calendar_cves.jsonl.gz 2025 > $X/pm_rerank.log 2>&1
CB="python3 $R/tests/compare_build.py"
$CB compare --checks $R/tests/compare/pm_rerank.json --ref $SC/factor-20261018/pm-r1 --cand $X/pm-r1 --out $O/compare_pm_rerank.json > $O/compare_pm_rerank.log 2>&1; grep -v ^MATCH $O/compare_pm_rerank.log
mkdir -p $CM
tm conf_fit python3 $G/confidence.py fit $SC/stage4-graded-1025_2207/chain/oof_composed_cves.jsonl.gz $X/pm-r1/pm_oof_cves.jsonl.gz $X/pm-r1/pm_rows_oof.npz $CM/lines.json > $X/conf_fit.log 2>&1
tm score bash $G/score.sh $RU/gold-20261014-test/final/best_fp32/val_preds.jsonl.gz $SC/gold-test-20261015/kernel_cia_classes_test_cves.jsonl.gz $X/score2026 > $X/score.log 2>&1
$CB compare --checks $R/tests/compare/ranker_score.json --ref $RL/serve2026 --cand $X/score2026 --map $RL/serve2026=$X/score2026 --out $O/compare_score.json > $O/compare_score.log 2>&1; grep -v ^MATCH $O/compare_score.log
cat $X/score2026/conf.json
tm score_again bash $G/score.sh $RU/gold-20261014-test/final/best_fp32/val_preds.jsonl.gz $SC/gold-test-20261015/kernel_cia_classes_test_cves.jsonl.gz $X/score2026 > $X/score_again.log 2>&1
grep -h "stage cache" $X/score_again.log
cp $TT $X/*.log $O/; cp $CM/lines.json $O/lines.json
echo "$(date +%T) CONFIDENCE DONE"
