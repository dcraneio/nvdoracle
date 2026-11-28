#!/usr/bin/env bash
set -u
R=$PROOF; cd $R/repo
export NVDORACLE_DATA=<data root> NVDORACLE_WORK=$R/work HF_HOME=<model cache>
export NVDORACLE_PYTHONPATH=$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm
export PYTHONPATH=$R/repo:$NVDORACLE_PYTHONPATH
echo "== (a) predict"; date -u +%FT%TZ
python3 -m nvdoracle predict --run $R/a --weights $NVDORACLE_WORK/runs/gold-20261014-full/evals/step_0004337/weights.safetensors --gpus 0,1 || exit 1
echo "== (a) score --no-text"; date -u +%FT%TZ
python3 -m nvdoracle score --run $R/a --no-text --models $NVDORACLE_DATA/models || exit 1
date -u +%FT%TZ; echo DONE
