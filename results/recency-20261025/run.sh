#!/bin/bash
# Recency-weighted pm-r1 and the calibrated whole-vector probability (2026-10-25).
#   1. structure check (entries chain.sh, score.sh, pm_rerank.py, confidence.py)
#   2. pm_rerank.py with RR_PM_HALFLIFE=2 (years) -> rw/pm-r1; unweighted baseline: confidence-1025_2255/pm-r1 (today's run, identical to serve)
#   3. per variant (base, rw): confidence.py fit (lines + calibration) on the graded chain's OOF and the variant's OOF rows; on 2026:
#      pm_serve.py arb (score2026 gold picks x the variant's 2026 per-metric picks, X 0.7), confidence.py apply -> E/<variant>/conf.json
#   4. checks (check_base.py): the base lines must equal the adopted lines; base conf.json whole/per_metric must equal today's.
set -u
R=$HOME/nvdoracle/repo; G=$R/analysis/reranker/gold; S=$(date +%m%d_%H%M); X=$HOME<working folder, not published>; O=$R/results/recency-20261025
mkdir -p $X $O; TT=$X/timings.txt
D=$NVDORACLE_DATA/derived; LAB=$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz; META=$D/meta-20260926.jsonl.gz; CNA=$D/cna-asof-nvd-20260928.jsonl.gz
SPLIT=$D/gold-20261014/split-gold-20261014.json; SC=$HOME<working folder, not published>; RU=$HOME/nvdoracle/runs; B=$SC/confidence-1025_2255
OOF=$SC/stage4-graded-1025_2207/chain/oof_composed_cves.jsonl.gz
trap "trap - INT TERM; echo interrupted; kill 0; exit 130" INT TERM
tm() { local n=$1; shift; echo "$(date +%FT%T%z) >> $n" | tee -a $TT; /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@" || { echo "FAILED $n" | tee -a $TT; exit 1; }; }
export PYTHONPATH=$R:$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm
cd $R; GG=analysis/reranker/gold
python3 tests/structure.py trace --root . --entry $GG/chain.sh --entry $GG/score.sh --entry $GG/pm_rerank.py --entry $GG/confidence.py --host desktop --out $O/trace.json > /dev/null
python3 tests/structure.py check --trace $O/trace.json --out $O/check.json | tail -1; grep -q '"pass": true' $O/check.json || { echo "STRUCTURE FAIL"; exit 1; }
PIN=$(python3 $G/cpu_layout.py env | sed 's/^export //')
tm pm_rerank_rw env $PIN RR_PM_HALFLIFE=2 python3 $G/pm_rerank.py $X/rw/pm-r1 $LAB $META $CNA $SC/speed-20261024/proof-r1/chain-r3/sections.secfacts.pkl $SPLIT \
  $SC/gold-rerank-20261014/experts_l1_1000_cves.jsonl.gz $SC/gold-test-20261015/kernel_cia_classes_test_cves.jsonl.gz $RU/gold-20261014-fold0,$RU/gold-20261014-fold1,$RU/gold-20261014-fold2,$RU/gold-20261014-fold3,$RU/gold-20261014-fold4 \
  bf16 $RU/gold-20261014-test/final/best_fp32/val_preds.jsonl.gz $SC/serve-20261016/oof_gold_cves.jsonl.gz $SC/serve-20261016/score2026_calendar_cves.jsonl.gz 2025 > $X/pm_rerank_rw.log 2>&1
for v in base rw; do
  P=$([ $v = base ] && echo $B/pm-r1 || echo $X/rw/pm-r1); E=$X/eval/$v; mkdir -p $E
  tm fit_$v python3 $G/confidence.py fit $OOF $P/pm_oof_cves.jsonl.gz $P/pm_rows_oof.npz $E/lines.json > $E/fit.log 2>&1
  tm arb_$v python3 $G/pm_serve.py arb $E/arb $B/score2026/gold_cves.jsonl.gz $P/pm_test_cves.jsonl.gz 0.7 > $E/arb.log 2>&1
  cp $P/pm_rows_test.npz $E/pm_rows.npz
  tm apply_$v python3 $G/confidence.py apply $E $E/lines.json > $E/apply.log 2>&1
  cp $E/conf.json $O/conf_$v.json; cp $E/lines.json $O/lines_$v.json; cp $E/arb.json $O/arb_$v.json
done
cp $X/rw/pm-r1/pm_summary.json $O/pm_summary_rw.json; cp $B/pm-r1/pm_summary.json $O/pm_summary_base.json
python3 $O/check_base.py $O $R/results/confidence-20261025/lines.json $B/score2026/conf.json
echo "$(date +%T) RECENCY DONE"
