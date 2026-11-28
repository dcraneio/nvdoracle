#!/usr/bin/env bash
# Launch one training run in the pinned training image, detached.
# Usage: harness/launch.sh <code_dir> <config.json> <gpus: "0" | "1" | "0,1"> <container_name> [--resume]
# Runs as the calling user (files stay deletable without sudo), host network (Prometheus),
# NCCL settings as used for TP=2 on this box (no P2P between the 5070 Ti pair).
# exec: the trainer (or torchrun) becomes the container's main process, so a docker stop /
# SIGTERM reaches it and it can save state before exiting.
set -u
CODE=$1; CFG=$2; GPUS=$3; NAME=$4; EXTRA=${5:-}
IMG=vllm/vllm-openai@sha256:c2914767605584b6d8f45686b82de173ecc99e781897aa3d0a66dacd72c51ae1
# Data, run and model-cache folders (config paths start from ${NVDORACLE_DATA}, ${NVDORACLE_WORK}, ${HF_HOME}; harness/train.py
# resolves them): the environment, else <repo>/data, <repo>/work and ~/.cache/huggingface. Each is mounted at the same path.
REPO=$(cd "$(dirname "$0")/.." && pwd); CODE=$(cd "$CODE" && pwd)
DATA=${NVDORACLE_DATA:-$REPO/data}; WORK=${NVDORACLE_WORK:-$REPO/work}; HFH=${HF_HOME:-$HOME/.cache/huggingface}; mkdir -p "$WORK"
CFG=$(cd "$(dirname "$CFG")" && pwd)/$(basename "$CFG")
MOUNTS=(); for d in "$DATA" "$WORK" "$HFH" "$CODE" "$(dirname "$CFG")" ${NVDORACLE_MOUNTS:-}; do  # each folder once, at its own path (NVDORACLE_MOUNTS: extra folders, space-separated)
  case " ${MOUNTS[*]} " in *" -v $d:$d "*) ;; *) MOUNTS+=(-v "$d:$d");; esac; done
N=$(echo "$GPUS" | tr ',' '\n' | wc -l)
if [ "$N" -gt 1 ]; then
  CMD="exec torchrun --standalone --nproc_per_node $N $CODE/harness/train.py $CFG $EXTRA"
else
  CMD="exec python3 $CODE/harness/train.py $CFG $EXTRA"
fi
docker run -d --name "$NAME" --gpus "\"device=$GPUS\"" --network host --shm-size 8g \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e HF_HOME="$HFH" -e HF_HUB_OFFLINE=1 \
  -e NVDORACLE_DATA="$DATA" -e NVDORACLE_WORK="$WORK" \
  -e HF_MODULES_CACHE=/tmp/hfmod -e NCCL_P2P_DISABLE=1 -e PYTHONUNBUFFERED=1 \
  "${MOUNTS[@]}" \
  --entrypoint bash "$IMG" -lc "$CMD"
