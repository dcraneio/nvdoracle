#!/bin/bash
# Gold reranker scoring of new CVEs . Stages, each through
# analysis/reranker/gold/stage_cache.py (repo root on PYTHONPATH):
#   secfacts    secfacts.py               sections file -> OUTDIR/sections.secfacts.pkl
#   kernel      kernel_classes.py classify  bug classes of the kernel CVEs (description + kernel sections) -> OUTDIR/kernel_classes_cves.jsonl.gz
#                                         (a stage since 2026-10-26; before, a precomputed file was passed in)
#   gold_score  serve.py score            gold reranker picks, confidences and lines (--window recent) -> OUTDIR/gold_cves.jsonl.gz
#   pm_score    pm_serve.py score         per-metric picks and confidences -> OUTDIR/pm_cves.jsonl.gz
#   arb         pm_serve.py arb           per-metric arbitration of the gold pick at confidence >= X -> OUTDIR/arb_cves.jsonl.gz
#   confidence  confidence.py apply       whole-vector and per-metric confidence and the 95% answers (family x era lines;
#                                         decided 2026-10-25) -> OUTDIR/conf_cves.jsonl.gz, OUTDIR/conf.json
#                                         (its inputs, OUTDIR/arb_cves.jsonl.gz and pm_rows.npz, are not command arguments, so they are
#                                         passed to the stage cache with --in; fixed 2026-10-26)
# Usage: analysis/reranker/gold/score.sh PREDS_JSONL_GZ OUTDIR [X] [GOLD_MODELDIR] [PM_MODELDIR] [SECTIONS_GZ|RELEASE_DIR] [CONF_LINES] [LABELS] [META] [CNA]
#   defaults: X 0.7; gold models $NVDORACLE_DATA/models/gold-serve-20261025-graded (graded picker label, adopted 2026-10-25
#   2026-10-25); per-metric models $NVDORACLE_DATA/models/pm-serve-20261018-warm; $NVDORACLE_SECTIONS, else the gold sections file; confidence lines
#   $NVDORACLE_DATA/models/confidence-20261025-graded/lines.json (confidence.py fit on the out-of-fold files of these models); the
#   training label, meta and CNA files (CVEs NVD has not scored: unscored.py build's files and extract_metadata.py's).
set -u
ROOT=$(cd "$(dirname "$0")/../../.." && pwd); G=$ROOT/analysis/reranker/gold
DATA=${NVDORACLE_DATA:-$ROOT/data}; WORK=${NVDORACLE_WORK:-$ROOT/work}  # data and run folders (analysis/paths.py)
export PYTHONPATH="$ROOT${NVDORACLE_PYTHONPATH:+:$NVDORACLE_PYTHONPATH}" OMP_NUM_THREADS=8 RR_JOBS=8 RR_PROCS=3
[ $# -ge 2 ] || { sed -n '2,16p' "$0"; exit 2; }
PREDS=$1; mkdir -p "$2"; OUT=$(cd "$2" && pwd); X=${3:-0.7}
GM=${4:-$DATA/models/gold-serve-20261025-graded}; PMD=${5:-$DATA/models/pm-serve-20261018-warm}
D=$DATA/derived; SEC=${6:-${NVDORACLE_SECTIONS:-$D/refs-sections-20261014-gold.jsonl.gz}}; SECF=$OUT/sections.secfacts.pkl; KC=$OUT/kernel_classes_cves.jsonl.gz
CL=${7:-$DATA/models/confidence-20261025-graded/lines.json}
LAB=${8:-$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz}; META=${9:-$D/meta-20260926.jsonl.gz}; CNA=${10:-$D/cna-asof-nvd-20260928.jsonl.gz}
ST="python3 $G/stage_cache.py --code $G"
trap "echo interrupted; kill 0; exit 130" INT TERM
$ST --name secfacts --watch $OUT --in $SEC --out $SECF -- python3 $G/secfacts.py $SEC $SECF || { echo "FAILED secfacts"; exit 1; }
$ST --name kernel_classify --watch $OUT --out $KC -- python3 $G/kernel_classes.py classify $KC $PREDS $LAB $META $SECF || { echo "FAILED kernel classes"; exit 1; }
$ST --name gold_score --watch $OUT --in $GM -- python3 $G/serve.py score $GM $OUT/gold $PREDS $LAB $META $CNA $SECF $KC --window recent || { echo "FAILED gold score"; exit 1; }
$ST --name pm_score --watch $OUT --in $PMD -- python3 $G/pm_serve.py score $PMD $OUT/pm $PREDS $LAB $META $CNA $SECF $KC --window recent || { echo "FAILED pm score"; exit 1; }
$ST --name arb --watch $OUT -- python3 $G/pm_serve.py arb $OUT/arb $OUT/gold_cves.jsonl.gz $OUT/pm_cves.jsonl.gz $X || { echo "FAILED arb"; exit 1; }
$ST --name confidence --watch $OUT --in $CL --in $OUT/arb_cves.jsonl.gz --in $OUT/pm_rows.npz -- python3 $G/confidence.py apply $OUT $CL || { echo "FAILED confidence"; exit 1; }
echo "wrote $OUT/arb_cves.jsonl.gz $OUT/conf_cves.jsonl.gz"
