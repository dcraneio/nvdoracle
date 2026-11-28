"""prepare: an NVD pull -> the run folder's inputs/ for every CVE in it that NVD has not scored with CVSS v3.1.

  labels.jsonl.gz, cna.jsonl.gz   analysis/reranker/gold/unscored.py build: the description through the training description rule,
                                  the CNA's and CISA-ADP's vectors as of the pull
  meta.jsonl.gz                   analysis/extract_metadata.py: filing organization and CWE ids
The pull is the folder harness/nvd_fetch.py writes (fetch DIR, then verify DIR)."""
import os, sys

from nvdoracle import common as C


def add_args(p):
    p.add_argument("pull", help="NVD pull folder (harness/nvd_fetch.py fetch DIR)")
    p.add_argument("--run", required=True, help="run folder; inputs/ is written in it")


def main(a, settings, info):
    C.need([os.path.join(a.pull, "manifest.json")])
    r = C.run_paths(a.run); inp = os.path.dirname(r["labels"]); os.makedirs(inp, exist_ok=True)
    tmp = os.path.join(inp, "build"); py = sys.executable
    S = C.Steps(inp, {"stage": "prepare", "pull": os.path.abspath(a.pull)}, settings, info)
    S.run("build", [py, os.path.join(C.REPO, "analysis", "reranker", "gold", "unscored.py"), "build", a.pull, tmp])
    for src, dst in (("labels-unscored.jsonl.gz", r["labels"]), ("cna-unscored.jsonl.gz", r["cna"]), ("build.json", os.path.join(inp, "build.json"))):
        os.replace(os.path.join(tmp, src), dst)
    os.rmdir(tmp)
    S.run("meta", [py, os.path.join(C.REPO, "analysis", "extract_metadata.py"), a.pull, r["labels"], r["meta"]])
    S.rec["end_utc"] = C.utc(); S.save()
    print("wrote %s (labels, cna, meta)" % inp)
