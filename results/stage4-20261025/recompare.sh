#!/bin/bash
# Stage 4 comparisons rerun with compare_build.py 4ce9aa67 (NaN JSON leaves equal) and the corrected leak-scan check list
# (strong mode writes leak_scan_strong.json / samples_strong.jsonl). Runs on the host named by $1. 2026-10-25.
set -u
R=$HOME/nvdoracle/repo
if [ "$1" = datahost ]; then
  PY=$HOME/nvdoracle/venv/bin/python; CB="$PY $R/tests/compare_build.py"; O=$R/results/stage4-20261025/datahost; X=<working folder, not published>
  W0=<working folder, not published>; T0=$NVDORACLE_DATA/teacher/fresh-1025_1632; W=<working folder, not published>; T=$NVDORACLE_DATA/teacher/fresh-1025_2105
  MAP=(--map 1025_1632=1025_2105 --map 728043e4=9d49a51d --map 1606cfd6=72e00c6a)
  $CB compare --checks $R/tests/compare/leak_scan.json --ref $X/leakscan-old --cand $X/leakscan-new --out $O/compare_leak_scan.json > $O/compare_leak_scan.log 2>&1; tail -1 $O/compare_leak_scan.log
  $CB compare --checks $R/tests/compare/gold_cache.json --ref $X/goldcache-old --cand $X/goldcache-new --out $O/compare_gold_cache.json > $O/compare_gold_cache.log 2>&1; tail -1 $O/compare_gold_cache.log
  $CB compare --checks $R/tests/compare/corpus.json --ref $W0 --cand $W "${MAP[@]}" --out $O/compare_corpus.json > $O/compare_corpus.log 2>&1; tail -1 $O/compare_corpus.log
  $CB compare --checks $R/tests/compare/teacher.json --ref $T0 --cand $T "${MAP[@]}" --out $O/compare_teacher.json > $O/compare_teacher.log 2>&1; tail -1 $O/compare_teacher.log
else
  export PYTHONPATH=$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm; CB="python3 $R/tests/compare_build.py"; O=$R/results/stage4-20261025/desktop
  BL=$HOME<working folder, not published>; X=$HOME<working folder, not published>
  $CB compare --checks $R/tests/compare/ranker_chain.json --ref $BL/chain --cand $X/chain --map $BL/chain=$X/chain --map $BL/cache=$X/cache --out $O/compare_chain.json > $O/compare_chain.log 2>&1; grep -v ^MATCH $O/compare_chain.log
  $CB compare --checks $R/tests/compare/ranker_score.json --ref $BL/score2026 --cand $X/score2026 --map $BL/score2026=$X/score2026 --out $O/compare_score.json > $O/compare_score.log 2>&1; tail -1 $O/compare_score.log
fi
echo "$(date +%T) RECOMPARE DONE"
