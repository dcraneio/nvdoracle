"""predict: the run folder's inputs/ -> encoder predictions (preds.jsonl.gz), from the description and CNA line only.

Writes encoder/config.json from the gold test run's config (configs/gold/gold-20261014-test.json) with: the labels and CNA lines from
inputs/, a split with every CVE in inputs/labels.jsonl.gz as val and no training rows, reference sections off, recency weighting off
(it weights training rows, and there are none), bf16 scoring. Then runs harness/train.py --score-only WEIGHTS in the pinned training
image (harness/launch.sh; Docker with the NVIDIA runtime) and copies final/best_bf16/val_preds.jsonl.gz to preds.jsonl.gz.
Ctrl+C stops the container."""
import gzip, json, os, shutil, subprocess, time

from nvdoracle import common as C

CONFIG = os.path.join(C.REPO, "configs", "gold", "gold-20261014-test.json")


def add_args(p):
    p.add_argument("--run", required=True, help="run folder with inputs/ (from prepare)")
    p.add_argument("--weights", default=os.path.join(C.DATA, "models", C.MODELS["encoder"]), help="encoder weights (.safetensors)")
    p.add_argument("--gpus", default="0", help='GPUs for the container: "0", "1" or "0,1" (default 0)')


def config(run, r):
    ids = [json.loads(l)["id"] for l in gzip.open(r["labels"], "rt", encoding="utf-8")]
    enc = os.path.join(os.path.abspath(run), "encoder"); os.makedirs(enc, exist_ok=True)
    split = os.path.join(enc, "split.json")
    with open(split, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"rule": "every CVE in inputs/labels.jsonl.gz as val; no training rows", "ids": {"train": [], "val": sorted(ids), "test": [], "ctivsp": []}}, f)
    cfg = json.load(open(CONFIG, encoding="utf-8"))
    cfg.update(labels=[os.path.abspath(r["labels"])], cna_asof=[os.path.abspath(r["cna"])], split=split, sections=None,
               rescore_precision="bf16", recency_half_life=None, out_dir=os.path.join(enc, "run"), tok_cache_dir=os.path.join(enc, "tokcache"))
    path = os.path.join(enc, "config.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f, indent=1)
    return enc, path, len(ids)


def main(a, settings, info):
    r = C.run_paths(a.run); C.need([r["labels"], r["cna"], a.weights])
    enc, cfg, n = config(a.run, r)
    S = C.Steps(enc, {"stage": "predict", "config": cfg, "weights": os.path.abspath(a.weights), "gpus": a.gpus, "cves": n}, settings, info)
    name = "nvdoracle-predict-%d" % os.getpid(); t0 = time.time()
    env = dict(os.environ, NVDORACLE_MOUNTS=" ".join([os.path.abspath(a.run), os.path.dirname(os.path.abspath(a.weights))]))
    subprocess.run(["bash", os.path.join(C.REPO, "harness", "launch.sh"), C.REPO, cfg, a.gpus, name,
                    "--score-only " + os.path.abspath(a.weights)], check=True, stdout=subprocess.DEVNULL, env=env)
    try:
        rc = int(subprocess.run(["docker", "wait", name], check=True, capture_output=True, text=True).stdout.strip())
        with open(os.path.join(enc, "container.log"), "w", encoding="utf-8", newline="\n") as f:
            subprocess.run(["docker", "logs", name], stdout=f, stderr=subprocess.STDOUT, check=False)
    finally:
        if subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True, text=True).stdout.strip() == "true":
            subprocess.run(["docker", "stop", name], capture_output=True)
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    S.rec["steps"].append({"name": "encoder", "seconds": round(time.time() - t0, 1), "exit": rc}); S.save()
    if rc:
        raise SystemExit("encoder failed (exit %d); see %s/container.log" % (rc, enc))
    shutil.copyfile(os.path.join(enc, "run", "final", "best_bf16", "val_preds.jsonl.gz"), r["preds"])
    S.rec["end_utc"] = C.utc(); S.save()
    print("wrote %s (%d CVEs)" % (r["preds"], n))
