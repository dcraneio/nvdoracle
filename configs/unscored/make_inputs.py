"""Split and configs for the bf16 encoder pass over the CVEs NVD has not scored (2026-10-26).
split: train = the gold test run split train ids (unchanged; read but not trained on in score-only mode); val = the 2026 test ids
(a labeled control: bf16 here vs the fp32 test predictions) + every unscored id; ctivsp, test empty.
config: the gold test run config (runs/gold-20261014-test.json) with labels and cna_asof as [training file, unscored file],
rescore_precision bf16, out_dir runs/unscored-20261026-bf16; smoke config = the same with val_subset 400 and its own out_dir.
Reads the files under NVDORACLE_DATA (analysis/paths.py; repo root on PYTHONPATH); writes the split next to the unscored inputs and
the configs into this folder, with paths from ${NVDORACLE_DATA} / ${NVDORACLE_WORK} for harness/train.py to resolve.
Usage: PYTHONPATH=<repo root> python3 configs/unscored/make_inputs.py"""
import gzip, hashlib, json, os
from analysis.paths import DATA, REPO
D = DATA + "/derived"; U = D + "/unscored-20260926"; W = os.path.dirname(os.path.abspath(__file__))
PD, PU = "${NVDORACLE_DATA}/derived", "${NVDORACLE_DATA}/derived/unscored-20260926"  # the same files as written into the configs
def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
base_split = D + "/gold-20261014/split-gold-test-20261015.json"; sp = json.load(open(base_split))
un = [json.loads(l)["id"] for l in gzip.open(U + "/labels-unscored.jsonl.gz", "rt")]
assert not set(un) & set(sp["ids"]["train"]) and not set(un) & set(sp["ids"]["val"])
split = {"rule": "2026-10-26 unscored bf16 pass: train = split-gold-test-20261015 train; val = its val (the 2026 test ids) + every unscored id",
         "source_split": {"path": base_split, "sha256": sha(base_split)}, "unscored_labels": {"path": U + "/labels-unscored.jsonl.gz", "sha256": sha(U + "/labels-unscored.jsonl.gz")},
         "counts": {"train": len(sp["ids"]["train"]), "val_2026": len(sp["ids"]["val"]), "val_unscored": len(un)},
         "ids": {"train": sp["ids"]["train"], "val": sorted(sp["ids"]["val"] + un), "test": [], "ctivsp": []}}
json.dump(split, open(U + "/split-unscored-20261026.json", "w"))
cfg = json.load(open(REPO + "/configs/gold/gold-20261014-test.json"))
cfg.update(labels=[PD + "/labels-clean-scrubbed-relabel-20260928.jsonl.gz", PU + "/labels-unscored.jsonl.gz"],
           cna_asof=[PD + "/cna-asof-nvd-20260928.jsonl.gz", PU + "/cna-unscored.jsonl.gz"], split=PU + "/split-unscored-20261026.json",
           rescore_precision="bf16", fp32_rescore=True, out_dir="${NVDORACLE_WORK}/runs/unscored-20261026-bf16")
json.dump(cfg, open(W + "/config-unscored-20261026-bf16.json", "w"), indent=1)
smoke = dict(cfg, val_subset=400, out_dir="${NVDORACLE_WORK}/runs/unscored-20261026-bf16-smoke")
json.dump(smoke, open(W + "/config-smoke.json", "w"), indent=1)
print(split["counts"], {k: cfg[k] for k in ("save_pooled", "train_set_predictions", "ctivsp_eval", "rescore_precision", "fp32_rescore", "out_dir")})
