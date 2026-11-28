#!/usr/bin/env bash
# Proof of the description-only chain (2026-11-23). (b) prepare on the frozen pull vs the 2026-10-26 unscored inputs;
# (a) predict + score --no-text on the 14,833 2026-scored CVEs vs the 2026-10-27 no-sections run.
set -u
R=$PROOF; cd $R/repo
export NVDORACLE_DATA=<data root> NVDORACLE_WORK=$R/work HF_HOME=<model cache>
export NVDORACLE_PYTHONPATH=$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm
export PYTHONPATH=$R/repo:$NVDORACLE_PYTHONPATH
D=$NVDORACLE_DATA/derived; P=$NVDORACLE_DATA/nvd/nvd-cves-20260926
echo "== (b) prepare"; date -u +%FT%TZ
python3 -m nvdoracle prepare $P --run $R/b || exit 1
sha256sum $R/b/inputs/labels.jsonl.gz $R/b/inputs/cna.jsonl.gz $R/b/inputs/meta.jsonl.gz
echo "== (a) inputs for the 2026 test CVEs from the study files"
python3 - <<'PY'
import gzip, json, os
R="$PROOF"; D="$NVDORACLE_DATA/derived"
ids=set(json.load(open(D+"/gold-20261014/split-gold-test-20261015.json"))["ids"]["val"]); os.makedirs(R+"/a/inputs",exist_ok=True)
for src,dst in ((D+"/labels-clean-scrubbed-relabel-20260928.jsonl.gz","labels"),(D+"/cna-asof-nvd-20260928.jsonl.gz","cna"),(D+"/meta-20260926.jsonl.gz","meta")):
    n=0
    with gzip.open(src,"rt",encoding="utf-8") as f, gzip.open(f"{R}/a/inputs/{dst}.jsonl.gz","wt",encoding="utf-8") as g:
        for l in f:
            if json.loads(l)["id"] in ids: g.write(l); n+=1
    print(dst, n)
PY
echo "== (a) predict"; date -u +%FT%TZ
python3 -m nvdoracle predict --run $R/a --weights $NVDORACLE_WORK/runs/gold-20261014-full/evals/step_0004337/weights.safetensors --gpus 0,1 || exit 1
echo "== (a) score --no-text"; date -u +%FT%TZ
python3 -m nvdoracle score --run $R/a --no-text --models $NVDORACLE_DATA/models || exit 1
date -u +%FT%TZ; echo DONE
