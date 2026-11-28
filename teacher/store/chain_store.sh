#!/bin/bash
# Teacher evidence store, fresh full build . Stages, all
# from this repository (repo root on PYTHONPATH; nothing outside the repo is imported or run):
#   evidence   teacher/build_evidence.py   parse-layer line store -> evidence docs (line store), packets, NVD stage 2, boiler model
#   base       teacher/store/build_base.py docs -> Parquet blocks (Rust split + hash)
#   index      teacher/store/build_index.py
#   clean      teacher/store/clean_layer.py      (folder: store/clean/<sha256[:8] of teacher/clean_evidence.py>)
#   mask       teacher/store/mask_layer.py       (cache: store/mask/<masker key>; teacher/masker.py, Rust kernel)
#   render     teacher/store/render.py           (view: store/view/<clean key>-<masker key>)
#   audit      teacher/store/audit_layer.py      leak_audit.json + leak_scan_strong.json (Rust kernel; cache store/audit/<key>)
#   inventory  teacher/store/view_tools.py inventory
# Per-stage wall/CPU in OUT/timings.txt; each stage's log in OUT/<stage>.log. Ctrl+C stops it (the stage's pool is torn down).
# Usage: MERGED_STORE=<parse-layer line store> teacher/store/chain_store.sh OUT_DIR      (PY: interpreter, default the venv's)
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd); export PYTHONPATH="$ROOT"
DATA=${NVDORACLE_DATA:-$ROOT/data}; WORK=${NVDORACLE_WORK:-$ROOT/work}  # data and run folders (analysis/paths.py)
PY=${PY:-$WORK/venv/bin/python}; T=$DATA/teacher
O=${1:?output folder}; MERGED_STORE=${MERGED_STORE:?line store of the parse layer}; S=$O/store; mkdir -p $O/models $S; TT=$O/timings.txt
REFMAP=$T/inputs/nvd-cves-20260926/refmap.json.gz
trap 'echo "$(date) teacher store build interrupted"; kill 0; exit 130' INT TERM
tm() { local n=$1; shift; /usr/bin/time -f "$(date +%FT%T%z) << $n wall_%e_s cpu_%U+%S_s maxrss_%M_KB" -a -o $TT "$@"; tail -1 $TT; }
tm evidence $PY $ROOT/teacher/build_evidence.py --out $O/evidence --merged-store $MERGED_STORE --boiler-out $O/models/boiler.pkl > $O/evidence.log 2>&1
tm base $PY $ROOT/teacher/store/build_base.py --docs $O/evidence/docs --out $S/base > $O/base.log 2>&1
tm index $PY $ROOT/teacher/store/build_index.py --store $S --evidence $O/evidence --refmap $REFMAP > $O/index.log 2>&1
CS=$(sha256sum $ROOT/teacher/clean_evidence.py | cut -c1-8); MK=$($PY $ROOT/teacher/masker.py key); C=$S/clean/$CS; V=$S/view/$CS-$MK
tm clean $PY $ROOT/teacher/store/clean_layer.py --store $S --evidence $O/evidence --boiler $O/models/boiler.pkl --refmap $REFMAP --out $C --workers 46 > $O/clean.log 2>&1
tm mask $PY $ROOT/teacher/store/mask_layer.py --clean $C --store $S --cache $S/mask --workers 46 > $O/mask.log 2>&1
tm render $PY $ROOT/teacher/store/render.py --clean $C --store $S --cache $S/mask --out $V > $O/render.log 2>&1
tm audit $PY $ROOT/teacher/store/audit_layer.py --view $V --nvd $O/evidence/nvd_stage2.jsonl.gz --cache $S/audit --workers 46 > $O/audit.log 2>&1
tm inventory $PY $ROOT/teacher/store/view_tools.py inventory $V > $O/inventory.log 2>&1
echo "$(date +%FT%T%z) done $V" | tee -a $TT
