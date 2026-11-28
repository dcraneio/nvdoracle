#!/bin/bash
# Stage 4, datahost (2026-10-25). One run after another so timings are not shared:
#   1. harness/refs/build_all.sh (new code) -> compared with the 16:32 build (tests/compare/corpus.json, teacher.json) + timing
#   2. gold section cache: old build_cache3.py, then harness/refs/build_section_cache.py -> tests/compare/gold_cache.json + timing
#   3. leak scan --strong on the 16:32 view: old leak_scan_r1.py, then teacher/leak_scan.py -> tests/compare/leak_scan.json + timing
# Results: $R/results/stage4-20261025/datahost/ (copied back to the Windows tree afterwards).
set -u
R=$HOME/nvdoracle/repo; PY=$HOME/nvdoracle/venv/bin/python; CB="$PY $R/tests/compare_build.py"; O=$R/results/stage4-20261025/datahost; mkdir -p $O
S=$(date +%m%d_%H%M); W=<working folder, not published>; T=$NVDORACLE_DATA/teacher/fresh-$S
W0=<working folder, not published>; T0=$NVDORACLE_DATA/teacher/fresh-1025_1632; X=<working folder, not published>; mkdir -p $X
TT=$O/times.txt; : > $TT
trap 'echo "$(date) stage 4 datahost interrupted"; kill 0; exit 130' INT TERM
tm() { local n=$1; shift; echo "$(date +%T) >> $n"; /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@"; }
echo "new build: corpus $W teacher $T"
tm build_all bash $R/harness/refs/build_all.sh $W $T > $O/build_all.out 2>&1 || { echo "FAILED build_all"; tail -5 $O/build_all.out; }
V0=$(basename $(ls -d $T0/store/view/*)); V1=$(basename $(ls -d $T/store/view/*)); echo "views $V0 -> $V1"
MAP=(--map 1025_1632=$S --map ${V0%-*}=${V1%-*} --map ${V0#*-}=${V1#*-})
$CB compare --checks $R/tests/compare/corpus.json --ref $W0 --cand $W "${MAP[@]}" --out $O/compare_corpus.json > $O/compare_corpus.log 2>&1; tail -1 $O/compare_corpus.log
$CB compare --checks $R/tests/compare/teacher.json --ref $T0 --cand $T "${MAP[@]}" --out $O/compare_teacher.json > $O/compare_teacher.log 2>&1; tail -1 $O/compare_teacher.log
$CB timing --ref $W0/timings.txt --cand $W/timings.txt --cand $W/stage_times.txt --out $O/timing_corpus.json > $O/timing_corpus.log 2>&1; cat $O/timing_corpus.log
$CB timing --ref $T0/timings.txt --cand $T/timings.txt --out $O/timing_teacher.json > $O/timing_teacher.log 2>&1; cat $O/timing_teacher.log
SEC=$NVDORACLE_DATA/derived/refs-sections-20261014-gold.jsonl.gz; TOK=$NVDORACLE_DATA/tokcache/sections-modernbert-large
rm -rf $X/goldcache-old $X/goldcache-new
tm goldcache_old $PY $HOME<working folder, not published> $X/goldcache-old 8192 $SEC --from-cache $TOK > $O/goldcache_old.log 2>&1 || echo "FAILED goldcache_old"
tm goldcache_new env PYTHONPATH=$R $PY $R/harness/refs/build_section_cache.py $X/goldcache-new 8192 $SEC --from-cache $TOK > $O/goldcache_new.log 2>&1 || echo "FAILED goldcache_new"
$CB compare --checks $R/tests/compare/gold_cache.json --ref $X/goldcache-old --cand $X/goldcache-new --out $O/compare_gold_cache.json > $O/compare_gold_cache.log 2>&1; tail -1 $O/compare_gold_cache.log
VIEW=$T0/store/view/$V0; NVD=$T0/evidence/nvd_stage2.jsonl.gz; rm -rf $X/leakscan-old $X/leakscan-new
tm leakscan_old $PY $HOME<working folder, not published> $VIEW $NVD $X/leakscan-old --strong > $O/leakscan_old.log 2>&1 || echo "FAILED leakscan_old"
tm leakscan_new env PYTHONPATH=$R $PY $R/teacher/leak_scan.py $VIEW $NVD $X/leakscan-new --strong > $O/leakscan_new.log 2>&1 || echo "FAILED leakscan_new"
$CB compare --checks $R/tests/compare/leak_scan.json --ref $X/leakscan-old --cand $X/leakscan-new --out $O/compare_leak_scan.json > $O/compare_leak_scan.log 2>&1; tail -1 $O/compare_leak_scan.log
cat $TT
echo "$(date +%T) STAGE4 DATAHOST DONE"
