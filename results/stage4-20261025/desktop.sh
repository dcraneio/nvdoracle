#!/bin/bash
# Stage 4, desktop (2026-10-25): the new gold reranker chain and scoring, cold (empty model,
# neighbour and stage caches, as the 16:57 baseline), then compared with baseline-ranker-1025_1657 (tests/compare/ranker_chain.json,
# ranker_score.json) + timing. Results: $R/results/stage4-20261025/desktop/ (copied back to the Windows tree afterwards).
set -u
R=$HOME/nvdoracle/repo; G=$R/analysis/reranker/gold; S=$(date +%m%d_%H%M); X=$HOME<working folder, not published>; BL=$HOME<working folder, not published>
O=$R/results/stage4-20261025/desktop; mkdir -p $O $X/cache; TT=$X/timings.txt
export RR_STAGE_CACHE=$X/cache/stages RR_CACHE=$X/cache/rerank-models NB_CACHE_DIR=$X/cache/nb_cache
trap "echo interrupted; kill 0; exit 130" INT TERM
echo "$(date +%FT%T%z) chain start $X" | tee -a $TT
/usr/bin/time -f "chain wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT bash $G/chain.sh $X/chain > $X/chain.log 2>&1 || echo "FAILED chain" | tee -a $TT
echo "$(date +%FT%T%z) score start" | tee -a $TT
/usr/bin/time -f "score2026 wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT bash $G/score.sh $HOME/nvdoracle/runs/gold-20261014-test/final/best_fp32/val_preds.jsonl.gz \
  $HOME<working folder, not published> $X/score2026 $HOME<working folder, not published> \
  $HOME<working folder, not published> > $X/score.log 2>&1 || echo "FAILED score" | tee -a $TT
echo "$(date +%FT%T%z) RUN DONE" | tee -a $TT
export PYTHONPATH=$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm; CB="python3 $R/tests/compare_build.py"
$CB compare --checks $R/tests/compare/ranker_chain.json --ref $BL/chain --cand $X/chain --map $BL/chain=$X/chain --map $BL/cache=$X/cache --out $O/compare_chain.json > $O/compare_chain.log 2>&1; tail -1 $O/compare_chain.log
$CB compare --checks $R/tests/compare/ranker_score.json --ref $BL/score2026 --cand $X/score2026 --map $BL/score2026=$X/score2026 --out $O/compare_score.json > $O/compare_score.log 2>&1; tail -1 $O/compare_score.log
$CB timing --ref $BL/chain.log --ref $BL/timings.txt --cand $X/chain.log --cand $X/chain/stage_times.txt --cand $TT --out $O/timing.json > $O/timing.log 2>&1; cat $O/timing.log
cp $X/chain.log $X/score.log $TT $O/
echo "$(date +%T) STAGE4 DESKTOP DONE"
