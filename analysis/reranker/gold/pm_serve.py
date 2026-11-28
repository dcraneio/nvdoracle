"""Per-metric reranker, fit once / score many, and per-metric arbitration of the gold reranker's pick (2026-10-18; speed
work 2026-10-24). Rows: pm_rows.py.

fit    training rows for every training CVE (fold-excluded neighbours and tables), one lambdarank picker + one binary confidence per
       metric on all of them (common.lgb_params). Saves the 16 models (models/pm_<metric>_bin.txt, _rank.txt; RR_CACHE: modelcache.py,
       kinds pmbin / pmrank), the TF-IDF pool and the scoring tables.
score  per-metric picks and confidences for the CVEs in PREDS (whole-pool neighbours, all-training tables, --window recent|calendar);
       writes OUTP_cves.jsonl.gz (id, era, pick, conf, nvd), OUTP_rows.npz (per-row predictions) and OUTP.json.
arb    the gold reranker's scoring output + the per-metric picks: on each metric where the per-metric value differs and its confidence
       (as written, 6 decimals) is >= X, take the per-metric value; the gold reranker's confidence, line and answered flag are kept.
Usage:
  python analysis/reranker/gold/pm_serve.py fit   MODELDIR LABELS META CNA SECTIONS_FACTS SPLIT_JSON L1_CVES KERNEL_CLASSES RUN_DIRS(comma) PREC REC_YEAR
  python analysis/reranker/gold/pm_serve.py score MODELDIR OUTP PREDS LABELS META CNA SECTIONS_FACTS KERNEL_CLASSES --window recent|calendar
  python analysis/reranker/gold/pm_serve.py arb   OUTP GOLD_SCORE_CVES PM_SCORE_CVES X
Environment: RR_JOBS threads per fit (default 8), RR_PROCS fit workers (default 3)."""
import collections, gzip, json, os, pickle, sys

import numpy as np
import scipy.sparse as sps

from analysis.reranker.gold import cpu_layout, features, modelcache, pm_rows, secfacts
from analysis.reranker.gold.common import (M, elapsed, ignore_sigint, jsonl, lgb_params, log, read_cna, read_labels, read_meta, sha256_file)

JOBS = int(os.environ.get("RR_JOBS", "8")); PROCS = int(os.environ.get("RR_PROCS", "3"))
PARAMS = lgb_params(JOBS)
_W = {}  # state the forked fit workers read


def read_inputs(LAB, META, CNA, SECT, want):
    lab, era, pub = read_labels(LAB, want); meta = read_meta(META, want); cna, tsc = read_cna(CNA, want); prod, nsec = secfacts.prod_nsec(SECT, want)
    return lab, era, pub, meta, cna, tsc, prod, nsec


def top_index(values, n):
    return {s: i for i, (s, _) in enumerate(collections.Counter(values).most_common(n))}


def _fit_metric(mi):
    msk = _W["mtr"] == mi; X, y, grp = _W["Xtr"][msk], _W["ytr"][msk], _W["gtr"][msk]; _, cnt = np.unique(grp, return_counts=True)
    got = [modelcache.save_model_file(kind, kind == "pmbin", X, y, cnt if kind == "pmrank" else None, PARAMS, pm_rows.CAT,
                                      os.path.join(_W["md"], "models", f"pm_{M[mi]}_{suf}.txt"), __file__) for kind, suf in (("pmbin", "bin"), ("pmrank", "rank"))]
    return mi, int(msk.sum()), got


def fit(a):
    MD, LAB, META, CNA, SECT, SPLIT, L1, KC, RUNS, PREC, REC_YEAR = a; os.makedirs(os.path.join(MD, "models"), exist_ok=True)
    with open(SPLIT) as f:
        tr_ids = set(json.load(f)["ids"]["train"])
    probs_tr = {}
    for rd in RUNS.split(","):
        for r in jsonl(rd + "/final/heldout_%s/heldout_preds.jsonl.gz" % PREC):
            if r["id"] in tr_ids:
                probs_tr[r["id"]] = r["metric_probs"]
    lab, era, pub, meta, cna, tsc, prod, nsec = read_inputs(LAB, META, CNA, SECT, set(probs_tr))
    l1 = {r["id"]: r for r in jsonl(L1)}; kcls = {r["id"]: r["class"] for r in jsonl(KC)}
    tr = sorted(c for c in probs_tr if c in lab and c in l1 and lab[c][1]); gold = {c: lab[c][1] for c in tr}; desc = {c: lab[c][0] for c in tr}
    fold = {c: int(l1[c]["fold"]) for c in tr}; fam_of = {c: pm_rows.family_of(c, meta) for c in tr}
    top_src = top_index((meta.get(c, ("", ""))[0] for c in tr), 60); top_cwe = top_index((meta.get(c, ("", "none"))[1] for c in tr), 60)
    top_fam = top_index((fam_of[c] for c in tr), 30)
    log("inputs: train", len(tr))
    vec = features.vectorizer(); Xp = vec.fit_transform([desc[c] for c in tr]); pool_fold = [fold[c] for c in tr]
    pprod = pm_rows.product_index(tr, prod); FOLDS = sorted(set(fold.values())); nb_tr = {}
    for f in FOLDS:  # each fold's search uses every core
        ids = [c for c in tr if fold[c] == f]
        nb_tr.update(pm_rows.neighbours(ids, [f] * len(ids), pool_fold, vec, Xp, desc, prod, pprod))
    log("train neighbours (per fold, parallel)")
    FS = {f: pm_rows.fam_tables([c for c in tr if fold[c] != f], gold, meta, prod, era, REC_YEAR) for f in FOLDS}
    FS["all"] = pm_rows.fam_tables(tr, gold, meta, prod, era, REC_YEAR)
    KT = {f: pm_rows.kernel_tables([c for c in tr if fold[c] != f], gold, fam_of, kcls) for f in FOLDS}; KT["all"] = pm_rows.kernel_tables(tr, gold, fam_of, kcls)
    hist = [c for c in tr if c in tsc]; H, keyf = pm_rows.drift_history(hist, gold, meta, cna, tsc); t_max = max(tsc[c] for c in hist); log("tables built")
    ctx = {"gold": gold, "cna": cna, "pool_gold": [gold[c] for c in tr], "fam_of": fam_of, "tsc": tsc, "t_max": t_max, "H": H, "keyf": keyf,
           "kcls": kcls, "desc": desc, "nsec": nsec, "pub": pub, "meta": meta, "prod": prod, "top_src": top_src, "top_cwe": top_cwe, "top_fam": top_fam,
           "nb": nb_tr, "fs": lambda c: FS[fold[c]], "kt": lambda c: KT[fold[c]]}
    Xtr, ytr, gtr, mtr, _ = pm_rows.rows_for_par(tr, probs_tr, ctx, recent=False)
    log("train rows", Xtr.shape)
    _W.update(Xtr=Xtr, ytr=ytr, gtr=gtr, mtr=mtr, md=MD)
    pool = cpu_layout.pool(min(PROCS, 8), JOBS, ignore_sigint); res = []
    try:
        res = list(pool.imap_unordered(_fit_metric, range(8)))
        pool.close(); pool.join()
    finally:
        pool.terminate()
    for mi, n, got in sorted(res):
        log("fit", M[mi], n, *got)
    state = {"tr": tr, "pool_gold": ctx["pool_gold"], "pool_fold": pool_fold, "pprod": pprod, "vec": vec, "FS_all": FS["all"], "KT_all": KT["all"],
             "H": H, "t_max": t_max, "top_src": top_src, "top_cwe": top_cwe, "top_fam": top_fam, "rec_year": REC_YEAR,
             "pm_rows_sha256": sha256_file(pm_rows.__file__), "inputs": {p: sha256_file(p) for p in (LAB, META, CNA, SPLIT, L1, KC)}, "runs": RUNS,
             "precision": PREC, "script_sha256": sha256_file(os.path.abspath(__file__))}
    sps.save_npz(os.path.join(MD, "pool_tfidf.npz"), Xp.tocsr())
    with open(os.path.join(MD, "state.pkl"), "wb") as f:
        pickle.dump(state, f, protocol=4)
    with open(os.path.join(MD, "fit.json"), "w") as f:
        json.dump({k: state[k] for k in ("rec_year", "pm_rows_sha256", "inputs", "runs", "precision", "script_sha256")}, f, indent=1)
    log("saved", MD)


def score(a):
    MD, OUTP, PREDS, LAB, META, CNA, SECT, KC, WMODE = a
    import lightgbm as lgb
    with open(os.path.join(MD, "state.pkl"), "rb") as f:
        S = pickle.load(f)
    probs = {r["id"]: r["metric_probs"] for r in jsonl(PREDS)}
    lab, era, pub, meta, cna, tsc, prod, nsec = read_inputs(LAB, META, CNA, SECT, set(probs))
    kcls = {r["id"]: r["class"] for r in jsonl(KC)}
    ids = sorted(c for c in probs if c in lab); gold = {c: lab[c][1] for c in ids}; desc = {c: lab[c][0] for c in ids}
    fam_of = {c: pm_rows.family_of(c, meta) for c in ids}
    nb = None
    if NB_IN and os.path.isfile(NB_IN):
        with open(NB_IN, "rb") as f:
            H = pickle.load(f)
        if H["key"] == features.nb_key(os.path.join(MD, "pool_tfidf.npz"), S["vec"], ids):
            nb = H["nb"]; log("neighbours from the gold stage", len(nb))
        else:
            log("gold-stage neighbours do not match this model folder or these CVEs; searching again")
    if nb is None:
        Xp = sps.load_npz(os.path.join(MD, "pool_tfidf.npz"))  # only needed for a search of its own
        nb = pm_rows.neighbours(ids, None, S["pool_fold"], S["vec"], Xp, desc, prod, S["pprod"]); log("neighbours", len(ids))
    ctx = {"gold": gold, "cna": cna, "pool_gold": S["pool_gold"], "fam_of": fam_of, "tsc": tsc, "t_max": S["t_max"], "H": S["H"],
           "keyf": pm_rows.assigner_keys(meta), "kcls": kcls, "desc": desc, "nsec": nsec, "pub": pub, "meta": meta, "prod": prod,
           "top_src": S["top_src"], "top_cwe": S["top_cwe"], "top_fam": S["top_fam"], "nb": nb, "fs": lambda c: S["FS_all"], "kt": lambda c: S["KT_all"]}
    X, y, g, mi, val = pm_rows.rows_for_par(ids, probs, ctx, recent=(WMODE == "recent")); log("rows", X.shape)
    pb = np.full(len(y), np.nan); pr = np.full(len(y), np.nan); PT = cpu_layout.physical_cores()  # per-row predictions
    for k, m in enumerate(M):
        msk = mi == k
        pb[msk] = lgb.Booster(model_file=os.path.join(MD, "models", f"pm_{m}_bin.txt")).predict(X[msk], num_threads=PT)
        pr[msk] = lgb.Booster(model_file=os.path.join(MD, "models", f"pm_{m}_rank.txt")).predict(X[msk], num_threads=PT)
    if np.isnan(pb).any():
        raise SystemExit("rows without a per-metric prediction")
    dec = pm_rows.decide(g, mi, val, pb, pr, ids)
    pm_rows.save_rows(OUTP + "_rows.npz", ids, g, mi, val, pb, pr)
    with gzip.open(OUTP + "_cves.jsonl.gz", "wt") as fo:
        for c in ids:
            fo.write(json.dumps({"id": c, "era": era.get(c), "pick": {m: dec[c][m][0] for m in M}, "conf": {m: round(dec[c][m][1], 6) for m in M},
                                 "nvd": "/".join("%s:%s" % (m, v) for m, v in zip(M, gold[c])) if gold[c] else None}) + "\n")
    with open(OUTP + ".json", "w") as f:
        json.dump({"script_sha256": sha256_file(os.path.abspath(__file__)), "model_dir": MD, "preds": PREDS, "preds_sha256": sha256_file(PREDS),
                   "window": WMODE, "cves": len(ids), "seconds": elapsed()}, f, indent=1)
    log("scored", len(ids))


def arb(a):
    OUTP, GS, PS, X = a; X = float(X)
    pmr = {r["id"]: r for r in jsonl(PS)}; st = collections.Counter(); changed = collections.Counter()
    with gzip.open(OUTP + "_cves.jsonl.gz", "wt") as fo:
        for r in jsonl(GS):
            q = dict(p.split(":") for p in r["pick"].split("/")); p = pmr[r["id"]]
            take = [m for m in M if p["pick"][m] != q[m] and p["conf"][m] >= X]; v = "/".join("%s:%s" % (m, p["pick"][m] if m in take else q[m]) for m in M)
            for m in take:
                changed[m] += 1
            out = dict(r, pick=v, gold_pick=r["pick"], arbitrated_metrics=take)
            if r.get("nvd"):
                out["ok"] = v == r["nvd"]; out["ok_gold_pick"] = r["pick"] == r["nvd"]; st["labeled"] += 1; st["ok"] += out["ok"]; st["ok_gold"] += out["ok_gold_pick"]
                st["ans_ok"] += out["ok"] and r["answered"]
            st["n"] += 1; st["answered"] += r["answered"]; st["changed"] += bool(take); fo.write(json.dumps(out) + "\n")
    s = {"script_sha256": sha256_file(os.path.abspath(__file__)), "gold_score": GS, "pm_score": PS, "X": X, "cves": st["n"], "vectors_changed": st["changed"],
         "metrics_changed": dict(changed), "answered": st["answered"] / st["n"]}
    if st["labeled"]:
        s.update(labeled=st["labeled"], exact=st["ok"] / st["labeled"], exact_gold_pick=st["ok_gold"] / st["labeled"],
                 accuracy_on_answered=st["ans_ok"] / st["answered"] if st["answered"] else None)
    with open(OUTP + ".json", "w") as f:
        json.dump(s, f, indent=1)
    print(json.dumps(s, indent=1))


NB_IN = None  # score --nb-in PATH: the gold stage's neighbour search (serve.py score --nb-out)


def main(argv):
    global NB_IN
    cmd, a = (argv[0], argv[1:]) if argv else (None, [])
    if "--nb-in" in a:
        i = a.index("--nb-in"); NB_IN = a[i + 1] if i + 1 < len(a) else None; a = a[:i] + a[i + 2:]
    if cmd == "fit" and len(a) == 11:
        return fit(a)
    if cmd == "score" and len(a) == 10 and a[8] == "--window" and a[9] in ("recent", "calendar"):
        return score(a[:8] + [a[9]])
    if cmd == "arb" and len(a) == 4:
        return arb(a)
    raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
