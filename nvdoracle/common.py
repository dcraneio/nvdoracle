"""Shared pieces of the command line: release names, run-folder layout, running a stage as a child process."""
import datetime, json, os, subprocess, sys, time

from analysis.paths import DATA, REPO

# the released models, under --models (default $NVDORACLE_DATA/models)
MODELS = {"encoder": "encoder-gold-20261014-full.safetensors", "gold": "gold-serve-20261025-graded", "pm": "pm-serve-20261018-warm", "lines": "confidence-20261025-graded/lines.json"}
CORPUS = "corpus-20261014-gold"  # the corpus release folder, under $NVDORACLE_DATA/release
ARB_X = 0.7  # per-metric arbitration threshold (score.sh default)
G = os.path.join(REPO, "analysis", "reranker", "gold")

# a run folder (--run DIR): prepare writes inputs/, predict writes preds.jsonl.gz, score writes score/
def run_paths(run):
    i = os.path.join(run, "inputs")
    return {"labels": os.path.join(i, "labels.jsonl.gz"), "meta": os.path.join(i, "meta.jsonl.gz"), "cna": os.path.join(i, "cna.jsonl.gz"),
            "preds": os.path.join(run, "preds.jsonl.gz"), "score": os.path.join(run, "score")}


def default_sections():
    if os.environ.get("NVDORACLE_SECTIONS"):
        return os.environ["NVDORACLE_SECTIONS"]
    p = os.path.join(DATA, "release", CORPUS)
    return p if os.path.isdir(p) else None


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def child_env(settings):
    env = dict(os.environ); env.update(settings)
    env["PYTHONPATH"] = os.pathsep.join([REPO] + [os.environ[k] for k in ("NVDORACLE_PYTHONPATH", "PYTHONPATH") if os.environ.get(k)])
    return env


def need(paths):
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        raise SystemExit("missing input: " + ", ".join(missing))


class Steps:
    """runs stage commands in order, one child process each; records each one's seconds in OUT/run.json"""

    def __init__(self, out, command, settings, info):
        self.out, self.env = out, child_env(settings)
        self.rec = {"command": command, "start_utc": utc(), "settings": settings, "machine": info, "python": sys.version.split()[0], "steps": []}
        self.path = os.path.join(out, "run.json")

    def run(self, name, argv):
        t0 = time.time(); print("[%s] %s" % (utc(), name), flush=True)
        p = subprocess.Popen(argv, env=self.env)
        try:
            rc = p.wait()
        finally:
            if p.poll() is None:
                p.terminate(); p.wait()
        s = round(time.time() - t0, 1)
        self.rec["steps"].append({"name": name, "seconds": s, "exit": rc}); self.save()
        if rc:
            raise SystemExit(f"{name} failed (exit {rc}); see the output above")

    def save(self):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.rec, f, indent=1)
