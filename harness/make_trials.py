#!/usr/bin/env python3
"""Write the bake-off tuning trial configs (the tuning design).

Usage: python3 harness/make_trials.py <git_commit> <out_dir> [--e2e]

--e2e writes the end-to-end test instead: one trial per encoder (middle learning rate), 60
updates, scored at 30 and 60 on a 2,000-CVE validation sample, with training-set
predictions on a 2,000-CVE sample, under runs/e2e-test. Everything else is identical.

One config per (encoder, learning rate). Paths start from ${NVDORACLE_DATA}, ${NVDORACLE_WORK} and ${HF_HOME}. Model-native settings:
each encoder uses its own family's classification recipe (pooling, pre-head, dropout) and
memory settings measured in the smoke runs. Every trial: batch 32 CVEs per update, up to 3
epochs, scored on the full 2025 year every quarter epoch (966 updates), best point kept.
"""
import json, os, sys

commit, out = sys.argv[1], sys.argv[2]
E2E = "--e2e" in sys.argv
H = "${NVDORACLE_WORK}"  # resolved by harness/train.py when the config is loaded
CODE = "%s/code/%s" % (H, commit)
RUNS = "%s/runs/%s" % (H, "e2e-test" if E2E else "bakeoff-tuning")
SNAP = {"modernbert-large": "${HF_HOME}/hub/models--answerdotai--ModernBERT-large/snapshots/45bb4654a4d5aaff24dd11d4781fa46d39bf8c13",
        "ettin-1b": "${HF_HOME}/hub/models--jhu-clsp--ettin-encoder-1b/snapshots/befd76be43d08b89ff9957012f3ff29d0842780b",
        "neobert": "${HF_HOME}/hub/models--chandar-lab--NeoBERT/snapshots/5424c8efeea6491b151d62dee55a752165407430"}
MODELS = {
    "modernbert-large": dict(model_name="answerdotai/ModernBERT-large", lrs=[1e-5, 3e-5, 5e-5, 8e-5], weight_decay=8e-6,
                             pooling="mean", pre_head="modernbert", head_dropout=0.0, gpus="0", fsdp=False,
                             max_tokens_per_batch=16384, eval_max_tokens=32768),
    "neobert": dict(model_name="chandar-lab/NeoBERT", lrs=[5e-6, 6e-6, 1e-5, 2e-5, 3e-5], weight_decay=1e-5,
                    pooling="cls", pre_head="neobert", head_dropout=0.1, gpus="1", fsdp=False,
                    trust_remote_code=True, extra_pythonpath=CODE + "/harness/shims",
                    max_tokens_per_batch=16384, eval_max_tokens=32768),
    "ettin-1b": dict(model_name="jhu-clsp/ettin-encoder-1b", lrs=[1e-5, 3e-5, 5e-5, 8e-5, 1e-4], weight_decay=8e-6,
                     pooling="mean", pre_head="modernbert", head_dropout=0.0, gpus="0,1", fsdp=True,
                     max_tokens_per_batch=16384, eval_max_tokens=16384),
}
COMMON = dict(labels="${NVDORACLE_DATA}/derived/labels-20260926.jsonl.gz", split="${NVDORACLE_DATA}/derived/split-20260926.json",
              batch_size=32, epochs=3, max_steps=11592, eval_every=966, warmup_frac=0.06, schedule="linear",
              grad_checkpointing=True, bf16=True, log_every=25, keep_weights="best", fp32_rescore=True,
              train_set_predictions=True, determinism_check=True, git_commit=commit,
              tok_cache_dir="${NVDORACLE_DATA}/tokcache",
              image_digest="vllm/vllm-openai@sha256:c2914767605584b6d8f45686b82de173ecc99e781897aa3d0a66dacd72c51ae1")
if E2E:
    COMMON.update(max_steps=60, eval_every=30, val_subset=2000, train_pred_subset=2000)
    E2E_LR = {"modernbert-large": 3e-5, "neobert": 1e-5, "ettin-1b": 3e-5}
    for m in MODELS:
        MODELS[m] = dict(MODELS[m], lrs=[E2E_LR[m]])
os.makedirs(out, exist_ok=True)
queue = []
for m, spec in MODELS.items():
    for lr in spec["lrs"]:
        name = "%s_lr%s" % (m, ("%.0e" % lr).replace("e-0", "e-"))
        c = dict(COMMON); c.update({k: v for k, v in spec.items() if k not in ("lrs", "gpus")})
        c.update(model_path=SNAP[m], lr=lr, out_dir="%s/%s" % (RUNS, name))
        json.dump(c, open(os.path.join(out, name + ".json"), "w", encoding="utf-8"), indent=1)
        queue.append({"name": name, "model": m, "gpus": spec["gpus"], "config": "%s/configs/%s.json" % (RUNS, name)})
lanes = {"phase1_gpu0": [q for q in queue if q["gpus"] == "0"], "phase1_gpu1": [q for q in queue if q["gpus"] == "1"],
         "phase2_both": [q for q in queue if q["gpus"] == "0,1"]}
json.dump({"code_dir": CODE, "runs_dir": RUNS, "lanes": lanes}, open(os.path.join(out, "queue.json"), "w", encoding="utf-8"), indent=1)
print({k: [q["name"] for q in v] for k, v in lanes.items()})
