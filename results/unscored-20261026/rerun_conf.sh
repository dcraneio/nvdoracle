#!/bin/bash
# Rerun after the confidence-stage cache fix (2026-10-26). The queue's confidence stage restored a stored
# result instead of running: its inputs (arb_cves.jsonl.gz, pm_rows.npz in the output folder) were not part of its cache key, so every
# folder got the 2026 fp32 confidence file. score.sh now passes them with --in. Same score.sh calls as queue.sh: every other stage is a
# cache hit, confidence runs. Then the per-CVE check on arb and confidence rows, the 2026 bf16 conf.json, and report.py.
set -u
R=$HOME/nvdoracle/repo; G=$R/analysis/reranker/gold; O=$R/results/unscored-20261026; X=$HOME<working folder, not published>
U=$NVDORACLE_DATA/derived/unscored-20260926; M=$NVDORACLE_DATA/models; D=$NVDORACLE_DATA/derived; K=$NVDORACLE_DATA/encoder/unscored-20261026-bf16; TT=$O/rerun_timings.txt
trap "trap - INT TERM; echo interrupted; kill 0; exit 130" INT TERM
tm() { local n=$1; shift; echo "$(date +%FT%T%z) >> $n" | tee -a $TT; /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@" || { echo "FAILED $n" | tee -a $TT; exit 1; }; }
export PYTHONPATH=$R:$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm
SS="$M/gold-serve-20261025-graded $M/pm-serve-20261018-warm $D/refs-sections-20261014-gold.jsonl.gz $M/confidence-20261025-graded/lines.json"
tm s2026 bash $G/score.sh $X/p2026_all.jsonl.gz $X/s2026 0.7 $SS > $X/s2026.rerun.log 2>&1
for k in 0 1; do tm s2026_part$k bash $G/score.sh $X/p2026_$k.jsonl.gz $X/s2026_part$k 0.7 $SS > $X/s2026_part$k.rerun.log 2>&1; done
DIRS=""
for f in $X/pun_*.jsonl.gz; do k=$(basename $f .jsonl.gz); DIRS="$DIRS $X/$k"
  tm $k bash $G/score.sh $f $X/$k 0.7 $SS $U/labels-unscored.jsonl.gz $U/meta-unscored.jsonl.gz $U/cna-unscored.jsonl.gz > $X/$k.rerun.log 2>&1; done
grep -h "stage cache" $X/*.rerun.log | awk '{print $3, $4}' | sort | uniq -c | tee -a $TT
python3 - $X <<'PY' | tee -a $TT
import gzip, json, sys
X = sys.argv[1]
for f in ("arb_cves", "conf_cves"):
    def rows(d): return {json.loads(l)["id"]: l for l in gzip.open("%s/%s.jsonl.gz" % (d, f), "rt")}
    w = rows(X + "/s2026"); p = {**rows(X + "/s2026_part0"), **rows(X + "/s2026_part1")}
    print("2026 per-CVE check", f, ": whole", len(w), "parts", len(p), "identical rows", sum(w[k] == p.get(k) for k in w))
for k in range(4):
    n = sum(1 for _ in gzip.open("%s/pun_%d/conf_cves.jsonl.gz" % (X, k), "rt")); a = sum(1 for _ in gzip.open("%s/pun_%d/arb_cves.jsonl.gz" % (X, k), "rt"))
    print("pun_%d: arb rows %d conf rows %d" % (k, a, n))
PY
cp $X/s2026/conf.json $O/conf_2026_bf16.json
tm report python3 $O/report.py $O $U/labels-unscored.jsonl.gz $DIRS > $O/report.log 2>&1; cat $O/report.log
cp $O/conf_unscored.jsonl.gz $O/report.json $K/ && echo "$(date +%T) RERUN DONE" | tee -a $TT
