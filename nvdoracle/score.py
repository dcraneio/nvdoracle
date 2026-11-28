"""score: encoder predictions -> reranked picks, per-metric arbitration, confidence and the 95% answers.

The steps of analysis/reranker/gold/score.sh, without its stage cache:
  secfacts    secfacts.py                   reference sections (corpus release folder or sections file) -> sections.secfacts.pkl
              (--no-text: an empty sections file, so every CVE is scored from its description and NVD/CNA fields only)
  kernel      kernel_classes.py classify    bug classes of the kernel CVEs -> kernel_classes_cves.jsonl.gz
  gold        serve.py score                gold reranker picks, confidences, lines (--window recent) -> gold_cves.jsonl.gz, gold.json
  pm          pm_serve.py score             per-metric picks and confidences -> pm_cves.jsonl.gz, pm_rows.npz, pm.json
  arb         pm_serve.py arb               per-metric arbitration of the gold pick at confidence >= 0.7 -> arb_cves.jsonl.gz, arb.json
  confidence  confidence.py apply           whole-vector and per-metric confidence, answered flags -> conf_cves.jsonl.gz, conf.json
LABELS, META and CNA describe the CVEs being scored (prepare writes them); the neighbour pools and tables come from the model folders."""
import gzip, json, os, shutil, sys, tempfile

from nvdoracle import common as C


def add_args(p):
    p.add_argument("--run", help="run folder: inputs/ and preds.jsonl.gz in, score/ out")
    p.add_argument("--preds", help="encoder predictions (jsonl.gz)"); p.add_argument("--labels"); p.add_argument("--meta"); p.add_argument("--cna")
    p.add_argument("--out", help="output folder")
    t = p.add_mutually_exclusive_group()
    t.add_argument("--sections", help="corpus release folder or sections .jsonl.gz (default $NVDORACLE_SECTIONS, else "
                                      "$NVDORACLE_DATA/release/" + C.CORPUS + ")")
    t.add_argument("--no-text", action="store_true", help="score without reference text (see README for the measured cost)")
    p.add_argument("--models", default=os.path.join(C.DATA, "models"), help="released model folder (default $NVDORACLE_DATA/models)")


def resolve(a):
    r = C.run_paths(a.run) if a.run else {}
    for k in ("preds", "labels", "meta", "cna"):
        setattr(a, k, getattr(a, k) or r.get(k))
    a.out = a.out or r.get("score")
    if not all((a.preds, a.labels, a.meta, a.cna, a.out)):
        raise SystemExit("score: give --run DIR, or --preds --labels --meta --cna --out")
    if not a.no_text:
        a.sections = a.sections or C.default_sections()
        if not a.sections:
            raise SystemExit("score: no reference text found; give --sections (the corpus release folder) or --no-text")


def main(a, settings, info):
    resolve(a)
    gm, pmd, lines = (os.path.join(a.models, C.MODELS[k]) for k in ("gold", "pm", "lines"))
    C.need([a.preds, a.labels, a.meta, a.cna, gm, pmd, lines] + ([] if a.no_text else [a.sections]))
    os.makedirs(a.out, exist_ok=True); out = os.path.abspath(a.out)
    sec = os.path.join(out, "no-sections.jsonl.gz") if a.no_text else os.path.abspath(a.sections)
    if a.no_text:
        gzip.open(sec, "wb").close()
    secf, kc, py = os.path.join(out, "sections.secfacts.pkl"), os.path.join(out, "kernel_classes_cves.jsonl.gz"), sys.executable
    S = C.Steps(out, {"stage": "score", "preds": a.preds, "labels": a.labels, "meta": a.meta, "cna": a.cna, "models": a.models,
                      "sections": None if a.no_text else sec, "no_text": a.no_text}, settings, info)
    io = [a.preds, a.labels, a.meta, a.cna, secf, kc]
    S.run("secfacts", [py, f"{C.G}/secfacts.py", sec, secf])
    S.run("kernel", [py, f"{C.G}/kernel_classes.py", "classify", kc, a.preds, a.labels, a.meta, secf])
    hand = tempfile.mkdtemp(prefix="nvdoracle-nb-"); nbf = os.path.join(hand, "neighbours.pkl")
    try:  # the per-metric stage reuses the gold stage's neighbour search (same pool and vectorizer; checked by fingerprint)
        S.run("gold", [py, f"{C.G}/serve.py", "score", gm, f"{out}/gold", *io, "--window", "recent", "--nb-out", nbf])
        S.run("pm", [py, f"{C.G}/pm_serve.py", "score", pmd, f"{out}/pm", *io, "--window", "recent", "--nb-in", nbf])
    finally:
        shutil.rmtree(hand, ignore_errors=True)
    S.run("arb", [py, f"{C.G}/pm_serve.py", "arb", f"{out}/arb", f"{out}/gold_cves.jsonl.gz", f"{out}/pm_cves.jsonl.gz", str(C.ARB_X)])
    S.run("confidence", [py, f"{C.G}/confidence.py", "apply", out, lines])
    S.rec["end_utc"] = C.utc(); S.save()
    print("wrote %s/arb_cves.jsonl.gz (picks) and %s/conf_cves.jsonl.gz (confidence, answers)" % (out, out))
