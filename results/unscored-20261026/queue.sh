#!/bin/bash
# After the bf16 encoder pass over the unscored CVEs (container unscored-encode, 2026-10-26): keep its outputs, then
# score.sh. 2026-10-26. Steps:
#   1. wait for the container; require val_preds with every split val id (2026 test + unscored)
#   2. copy the run (final/best_bf16 with predictions, probabilities, logits and pooled vectors; manifest, config, console, summary)
#      and the <working folder, not published> code, split and configs to $NVDORACLE_DATA/encoder/unscored-20261026-bf16 (second disk), sha256 listed
#   3. 2026 control from the bf16 predictions: score.sh whole, and in two parts (per-CVE scoring check); conf.json vs the fp32 one
#   4. score.sh on the unscored CVEs in chunks of 60,000 (unscored label, meta and CNA files), then report.py (answered shares; NVD v3.0)
set -u
R=$HOME/nvdoracle/repo; G=$R/analysis/reranker/gold; O=$R/results/unscored-20261026; W=$HOME<working folder, not published>
RUN=$HOME/nvdoracle/runs/unscored-20261026-bf16; K=$NVDORACLE_DATA/encoder/unscored-20261026-bf16; X=$HOME<working folder, not published>
U=$NVDORACLE_DATA/derived/unscored-20260926; M=$NVDORACLE_DATA/models; TT=$O/queue_timings.txt; mkdir -p $X $O
trap "trap - INT TERM; echo interrupted; kill 0; exit 130" INT TERM
tm() { local n=$1; shift; echo "$(date +%FT%T%z) >> $n" | tee -a $TT; /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@" || { echo "FAILED $n" | tee -a $TT; exit 1; }; }
while [ "$(docker inspect -f '{{.State.Status}}' unscored-encode 2>/dev/null)" = running ]; do sleep 60; done
echo "$(date +%T) encoder container: $(docker inspect -f '{{.State.Status}} exit {{.State.ExitCode}}' unscored-encode)" | tee -a $TT
P=$RUN/final/best_bf16/val_preds.jsonl.gz
python3 - $P $W/split-unscored-20261026.json <<'PY' || { echo "FAILED predictions incomplete" | tee -a $TT; exit 1; }
import gzip, json, sys
got = {json.loads(l)["id"] for l in gzip.open(sys.argv[1], "rt")}; want = set(json.load(open(sys.argv[2]))["ids"]["val"])
print("predictions", len(got), "val ids", len(want), "missing", len(want - got)); sys.exit(0 if want <= got else 1)
PY
mkdir -p $K && cp -a $RUN/final $RUN/manifest.json $RUN/console.log $RUN/data_accounting.json $K/ && cp -a $W/code $W/split-unscored-20261026.json $W/config-unscored-20261026-bf16.json $W/make_inputs.py $K/ \
  && (cd $K && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS) || { echo "FAILED keep copy" | tee -a $TT; exit 1; }
echo "$(date +%T) kept: $(du -sh $K | cut -f1) in $K" | tee -a $TT
export PYTHONPATH=$R:$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm
D=$NVDORACLE_DATA/derived; LAB=$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz
python3 $O/split_preds.py $P 7500 $X/p2026 $LAB | tee -a $TT
zcat $X/p2026_0.jsonl.gz $X/p2026_1.jsonl.gz | gzip > $X/p2026_all.jsonl.gz
SS="$M/gold-serve-20261025-graded $M/pm-serve-20261018-warm $D/refs-sections-20261014-gold.jsonl.gz $M/confidence-20261025-graded/lines.json"
tm score2026_bf16 bash $G/score.sh $X/p2026_all.jsonl.gz $X/s2026 0.7 $SS > $X/s2026.log 2>&1
for k in 0 1; do tm score2026_bf16_part$k bash $G/score.sh $X/p2026_$k.jsonl.gz $X/s2026_part$k 0.7 $SS > $X/s2026_part$k.log 2>&1; done
python3 - $X <<'PY' | tee -a $TT
import gzip, json, sys
X = sys.argv[1]
def rows(d): return {json.loads(l)["id"]: l for l in gzip.open(d + "/conf_cves.jsonl.gz", "rt")}
w = rows(X + "/s2026"); p = {**rows(X + "/s2026_part0"), **rows(X + "/s2026_part1")}
print("2026 per-CVE check: whole", len(w), "parts", len(p), "identical rows", sum(w[k] == p.get(k) for k in w))
PY
cp $X/s2026/conf.json $O/conf_2026_bf16.json; cp $R/results/recency-20261025/conf_score_sh.json $O/conf_2026_fp32.json
python3 $O/split_preds.py $P 60000 $X/pun $U/labels-unscored.jsonl.gz | tee -a $TT
DIRS=""
for f in $X/pun_*.jsonl.gz; do k=$(basename $f .jsonl.gz); DIRS="$DIRS $X/$k"
  tm score_$k bash $G/score.sh $f $X/$k 0.7 $SS $U/labels-unscored.jsonl.gz $U/meta-unscored.jsonl.gz $U/cna-unscored.jsonl.gz > $X/$k.log 2>&1; done
tm report python3 $O/report.py $O $U/labels-unscored.jsonl.gz $DIRS > $O/report.log 2>&1; cat $O/report.log
cp $O/conf_unscored.jsonl.gz $O/report.json $K/ && echo "$(date +%T) QUEUE DONE" | tee -a $TT
