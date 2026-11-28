#!/usr/bin/env bash
# Package, then a clean check from the packaged files alone: predict + score --no-text on the 2026 test CVEs must give the chain proof's outputs.
set -u
R=$BUILD; cd $R/repo; D=$NVDORACLE_DATA; OUT=$D/release/zenodo-v1
export PYTHONPATH=$R/repo:$D/pydeps/analysis2:$D/pydeps/lgbm
date -u +%FT%TZ
python3 release/package.py $D/models $NVDORACLE_WORK/runs/gold-20261014-full/evals/step_0004337/weights.safetensors $D/release/corpus-20261014-gold $D/release/scored-20260926 $OUT v1 || exit 1
(cd $OUT && sha256sum -c SHA256SUMS) || exit 1
echo "== clean check"; date -u +%FT%TZ
C=$R/clean; rm -rf $C; mkdir -p $C/data $C/a/inputs
python3 -c "import zipfile;zipfile.ZipFile('$OUT/nvdoracle-models-v1.zip').extractall('$C/data')"
python3 - <<'PY'
import gzip, json
C="$BUILD/clean"; D="$NVDORACLE_DATA/derived"
ids=set(json.load(open(D+"/gold-20261014/split-gold-test-20261015.json"))["ids"]["val"])
for src,dst in ((D+"/labels-clean-scrubbed-relabel-20260928.jsonl.gz","labels"),(D+"/cna-asof-nvd-20260928.jsonl.gz","cna"),(D+"/meta-20260926.jsonl.gz","meta")):
    with gzip.open(src,"rt",encoding="utf-8") as f, gzip.open(f"{C}/a/inputs/{dst}.jsonl.gz","wt",encoding="utf-8") as g:
        for l in f:
            if json.loads(l)["id"] in ids: g.write(l)
PY
export NVDORACLE_DATA=$C/data NVDORACLE_WORK=$C/work HF_HOME=<model cache> NVDORACLE_PYTHONPATH=$D/pydeps/analysis2:$D/pydeps/lgbm
python3 -m nvdoracle predict --run $C/a --gpus 0,1 || exit 1
python3 -m nvdoracle score --run $C/a --no-text || exit 1
for f in preds.jsonl.gz score/arb_cves.jsonl.gz score/conf_cves.jsonl.gz; do echo "$f $(zcat $C/a/$f | sha256sum | cut -c1-16)"; done
date -u +%FT%TZ; echo DONE
