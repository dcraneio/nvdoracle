"""pm-r1: the per-metric reranker's out-of-fold and 2026 run (2026-10-18 as pm_rerank_r1.py fef0565d; speed work
2026-10-24, pinned fit pool as pm_rerank_r1pp.py). Rows: pm_rows.py.

Out-of-fold (CVEs scored through 2025): the reranker's five folds (LEVEL1_CVES); neighbour pools, family and kernel tables exclude the
CVE's own fold; drift windows use every training label, as the chain does. 2026 (TEST_PREDS): models fitted on every training row;
windows in 'recent' mode (a key's window ends at its latest training label when the calendar window has run past the labels).
Models: per metric a LightGBM lambdarank picker and a binary yes/no whose probability for the picked value is that metric's
confidence (common.lgb_params); 40 out-of-fold fits + 8 test fits on cpu_layout.pool (pinned when the RR_* layout says so), each job
slicing the fork-inherited row arrays. Evaluation against the gold reranker's picks (OOF_PICKS, TEST_PICKS: id, pick, raw).
Outputs: OUTDIR/pm_oof_cves.jsonl.gz, OUTDIR/pm_test_cves.jsonl.gz (per-metric picks and confidences), OUTDIR/pm_summary.json,
OUTDIR/pm_rows_oof.npz and pm_rows_test.npz (every value row with both model scores, pm_rows.save_rows; added 2026-10-25 for
confidence.py fit).
Usage: python analysis/reranker/gold/pm_rerank.py OUTDIR LABELS META CNA SECTIONS_FACTS SPLIT_JSON L1_CVES KERNEL_CLASSES RUN_DIRS(comma)
       PREC TEST_PREDS OOF_PICKS TEST_PICKS REC_YEAR
Environment: RR_JOBS threads per fit (default 8), RR_PROCS fit workers (default 3); RR_PM_HALFLIFE=H (years) weights each training CVE
0.5 ** ((REC_YEAR - its era) / H) in both models (recency weighting, 2026-10-25; unset: unweighted, as before);
PM_SMOKE=N subsamples N training CVEs with small models (smoke test only, never a result)."""
import collections, gzip, json, os, sys

import numpy as np

from analysis.reranker.gold import cpu_layout, features, pm_rows, secfacts
from analysis.reranker.gold.common import (M, VALUES, by_id, elapsed, ignore_sigint, jsonl, lgb_params, log, read_cna, read_labels, read_meta,
                                           sha256_file, vd)

JOBS = int(os.environ.get("RR_JOBS", "8")); PROCS = int(os.environ.get("RR_PROCS", "3"))
HALFLIFE = float(os.environ["RR_PM_HALFLIFE"]) if os.environ.get("RR_PM_HALFLIFE") else None
PARAMS = lgb_params(JOBS)
_W = {}  # state the forked fit workers read


def job(j):
    """one fit: ('oof', metric, fold) trains on the metric's rows outside the fold and scores the fold; ('test', metric, -1) trains on
    all of the metric's rows and scores the 2026 rows"""
    import lightgbm as lgb
    kind, mi, f = j; W = _W
    if kind == "oof":
        trm = (W["mtr"] == mi) & (W["ftr"] != f); Xte = W["Xtr"][(W["mtr"] == mi) & (W["ftr"] == f)]
    else:
        trm = W["mtr"] == mi; Xte = W["Xte"][W["mte"] == mi]
    X, y, grp = W["Xtr"][trm], W["ytr"][trm], W["gtr"][trm]; sw = W["wtr"][trm] if W["wtr"] is not None else None
    mb = lgb.LGBMClassifier(**W["params"]); mb.fit(X, y, sample_weight=sw, categorical_feature=pm_rows.CAT)
    _, cnt = np.unique(grp, return_counts=True)
    mr = lgb.LGBMRanker(objective="lambdarank", **W["params"]); mr.fit(X, y, sample_weight=sw, group=cnt, categorical_feature=pm_rows.CAT)
    return j, mb.predict_proba(Xte)[:, 1], mr.predict(Xte)


def curve(conf, ok):
    o = np.argsort(-conf, kind="stable"); acc = np.cumsum(ok[o]) / np.arange(1, len(o) + 1)

    def cov(b):
        w = np.flatnonzero(acc >= b); return round((w[-1] + 1) / len(o), 4) if len(w) else 0.0
    return {"acc": round(float(ok.mean()), 4), "coverage_at_0.95": cov(0.95), "coverage_at_0.90": cov(0.90), "aurc": round(float(np.mean(1 - acc)), 4)}


def evaluate(ids, dec, probs, gold, rr_pick, rr_raw):
    res = {"cves": len(ids), "per_metric": {}}
    for m in M:
        mi = M.index(m); g = np.array([gold[c][mi] for c in ids])
        pm = np.array([dec[c][m][0] for c in ids]); pc = np.array([dec[c][m][1] for c in ids])
        hv = np.array([VALUES[m][int(np.argmax(probs[c][m]))] for c in ids]); hc = np.array([float(max(probs[c][m])) for c in ids])
        rv = np.array([rr_pick[c][mi] for c in ids])
        res["per_metric"][m] = {"pm_rerank": curve(pc, (pm == g).astype(float)), "head": curve(hc, (hv == g).astype(float)),
                                "gold_reranker_pick_acc": round(float((rv == g).mean()), 4)}
    okv = np.array([all(dec[c][m][0] == gold[c][mi] for mi, m in enumerate(M)) for c in ids], float)
    conf = np.array([np.prod([dec[c][m][1] for m in M]) for c in ids])
    lines = {m: None for m in M}
    for m in M:  # per-metric 0.95 line on the pm confidence (global sort), for the all-eight-answered view
        mi = M.index(m); g = np.array([gold[c][mi] for c in ids]); pc = np.array([dec[c][m][1] for c in ids]); ok = np.array([dec[c][m][0] for c in ids]) == g
        o = np.argsort(-pc, kind="stable"); acc = np.cumsum(ok[o]) / np.arange(1, len(o) + 1); w = np.flatnonzero(acc >= 0.95)
        lines[m] = float(pc[o][w[-1]]) if len(w) else float("inf")
    all8 = np.array([all(dec[c][m][1] >= lines[m] for m in M) for c in ids])
    rok = np.array([rr_pick[c] == gold[c] for c in ids], float); rraw = np.array([rr_raw[c] for c in ids])
    res["composed"] = {"pm_composed_confidence": curve(conf, okv), "gold_reranker_own_confidence": curve(rraw, rok),
                       "all8_answered_share": round(float(all8.mean()), 4), "exact_on_all8": round(float(okv[all8].mean()), 4) if all8.any() else None,
                       "per_metric_lines": {m: (round(v, 4) if np.isfinite(v) else None) for m, v in lines.items()}}
    return res


def main(argv):
    OUT, LAB, META, CNA, SECT, SPLIT, L1, KC, RUNS, PREC, TESTP, OOFP, TESTPK, REC_YEAR = argv
    os.makedirs(OUT, exist_ok=True); params = dict(PARAMS)
    with open(SPLIT) as f:
        tr_ids = set(json.load(f)["ids"]["train"])
    probs_tr = {}
    for rd in RUNS.split(","):
        for r in jsonl(rd + "/final/heldout_%s/heldout_preds.jsonl.gz" % PREC):
            if r["id"] in tr_ids:
                probs_tr[r["id"]] = r["metric_probs"]
    probs_te = {r["id"]: r["metric_probs"] for r in jsonl(TESTP)}
    want = set(probs_tr) | set(probs_te)
    lab, era, pub = read_labels(LAB, want); meta = read_meta(META, want); cna, tsc = read_cna(CNA, want); prod, nsec = secfacts.prod_nsec(SECT, want)
    l1 = by_id(L1); kcls = {r["id"]: r["class"] for r in jsonl(KC)}
    tr = sorted(c for c in probs_tr if c in lab and c in l1 and lab[c][1]); te = sorted(c for c in probs_te if c in lab and lab[c][1])
    if os.environ.get("PM_SMOKE"):  # smoke test only: subsample and shrink the models; never used for a result
        rng = np.random.default_rng(1); n = int(os.environ["PM_SMOKE"])
        tr = sorted(rng.choice(tr, size=min(n, len(tr)), replace=False).tolist()); te = sorted(rng.choice(te, size=min(n // 3, len(te)), replace=False).tolist())
        params.update(n_estimators=20, num_leaves=15, min_child_samples=5)
    gold = {c: lab[c][1] for c in tr + te}; desc = {c: lab[c][0] for c in tr + te}
    fold = {c: int(l1[c]["fold"]) for c in tr}; fam_of = {c: pm_rows.family_of(c, meta) for c in tr + te}
    top_src = {s: i for i, (s, _) in enumerate(collections.Counter(meta.get(c, ("", ""))[0] for c in tr).most_common(60))}
    top_cwe = {s: i for i, (s, _) in enumerate(collections.Counter(meta.get(c, ("", "none"))[1] for c in tr).most_common(60))}
    top_fam = {s: i for i, (s, _) in enumerate(collections.Counter(fam_of[c] for c in tr).most_common(30))}
    log("inputs: train", len(tr), "test", len(te))
    rr_pick, rr_raw = {}, {}
    for f in (OOFP, TESTPK):
        for r in jsonl(f):
            rr_pick[r["id"]] = vd(r["pick"]); rr_raw[r["id"]] = float(r["raw"])
    vec = features.vectorizer(); Xp = vec.fit_transform([desc[c] for c in tr]); pool_fold = [fold[c] for c in tr]
    pprod = pm_rows.product_index(tr, prod)
    nb_tr = pm_rows.neighbours(tr, [fold[c] for c in tr], pool_fold, vec, Xp, desc, prod, pprod); log("train neighbours")
    nb_te = pm_rows.neighbours(te, None, pool_fold, vec, Xp, desc, prod, pprod); log("test neighbours")
    FOLDS = sorted(set(fold.values()))
    FS = {f: pm_rows.fam_tables([c for c in tr if fold[c] != f], gold, meta, prod, era, REC_YEAR) for f in FOLDS}
    FS["all"] = pm_rows.fam_tables(tr, gold, meta, prod, era, REC_YEAR)
    KT = {f: pm_rows.kernel_tables([c for c in tr if fold[c] != f], gold, fam_of, kcls) for f in FOLDS}; KT["all"] = pm_rows.kernel_tables(tr, gold, fam_of, kcls)
    hist = [c for c in tr if c in tsc]; H, keyf = pm_rows.drift_history(hist, gold, meta, cna, tsc); t_max = max(tsc[c] for c in hist); log("tables built")
    base = {"gold": gold, "cna": cna, "pool_gold": [gold[c] for c in tr], "fam_of": fam_of, "tsc": tsc, "t_max": t_max, "H": H, "keyf": keyf,
            "kcls": kcls, "desc": desc, "nsec": nsec, "pub": pub, "meta": meta, "prod": prod, "top_src": top_src, "top_cwe": top_cwe, "top_fam": top_fam}
    Xtr, ytr, gtr, mtr, vtr = pm_rows.rows_for_par(tr, probs_tr, dict(base, nb=nb_tr, fs=lambda c: FS[fold[c]], kt=lambda c: KT[fold[c]]), recent=False)
    log("train rows", Xtr.shape)
    Xte, yte, gte, mte, vte = pm_rows.rows_for_par(te, probs_te, dict(base, nb=nb_te, fs=lambda c: FS["all"], kt=lambda c: KT["all"]), recent=True)
    log("test rows", Xte.shape)
    ftr = np.array([fold[c] for c in tr])[gtr]
    wtr = (0.5 ** ((int(REC_YEAR) - np.array([int(era[c]) for c in tr], float)) / HALFLIFE))[gtr] if HALFLIFE else None  # per row: its CVE's weight
    jobs = [("oof", mi, f) for mi in range(8) for f in FOLDS] + [("test", mi, -1) for mi in range(8)]
    size = {j: int(((mtr == j[1]) & (ftr != j[2])).sum()) if j[0] == "oof" else int((mtr == j[1]).sum()) for j in jobs}
    jobs.sort(key=lambda j: -size[j]); log("fitting", len(jobs), "jobs")
    pb_tr = np.full(len(ytr), np.nan); pr_tr = np.full(len(ytr), np.nan); pb_te = np.full(len(yte), np.nan); pr_te = np.full(len(yte), np.nan)
    _W.update(Xtr=Xtr, ytr=ytr, gtr=gtr, mtr=mtr, ftr=ftr, wtr=wtr, Xte=Xte, mte=mte, params=params)
    pool = cpu_layout.pool(PROCS, JOBS, ignore_sigint)
    try:
        for (kind, mi, f), pb, pr in pool.imap_unordered(job, jobs):
            if kind == "oof":
                msk = (mtr == mi) & (ftr == f); pb_tr[msk] = pb; pr_tr[msk] = pr
            else:
                msk = mte == mi; pb_te[msk] = pb; pr_te[msk] = pr
            log("done", kind, M[mi], f)
        pool.close(); pool.join()
    finally:
        pool.terminate()
    _W.clear()
    if np.isnan(pb_tr).any() or np.isnan(pb_te).any():
        raise SystemExit("rows without a prediction")
    dec_tr = pm_rows.decide(gtr, mtr, vtr, pb_tr, pr_tr, tr); dec_te = pm_rows.decide(gte, mte, vte, pb_te, pr_te, te)
    pm_rows.save_rows(os.path.join(OUT, "pm_rows_oof.npz"), tr, gtr, mtr, vtr, pb_tr, pr_tr)
    pm_rows.save_rows(os.path.join(OUT, "pm_rows_test.npz"), te, gte, mte, vte, pb_te, pr_te)
    for name, ids, dec in (("pm_oof_cves", tr, dec_tr), ("pm_test_cves", te, dec_te)):
        with gzip.open(os.path.join(OUT, name + ".jsonl.gz"), "wt") as fo:
            for c in ids:
                fo.write(json.dumps({"id": c, "era": era.get(c), "pick": {m: dec[c][m][0] for m in M}, "conf": {m: round(dec[c][m][1], 6) for m in M},
                                     "nvd": "/".join("%s:%s" % (m, v) for m, v in zip(M, gold[c]))}) + "\n")
    ids25 = [c for c in tr if era.get(c) == "2025"]
    summ = {"script": "analysis/reranker/gold/pm_rerank.py", "script_sha256": sha256_file(os.path.abspath(__file__)), "columns": pm_rows.COLS,
            "params": params, "pmin": pm_rows.PMIN, "rec_year": REC_YEAR, **({"recency_halflife_years": HALFLIFE} if HALFLIFE else {}),
            "inputs": {p: sha256_file(p) for p in (LAB, META, CNA, SPLIT, L1, KC, TESTP, OOFP, TESTPK)}, "runs": RUNS, "precision": PREC,
            "rows": {"train": int(len(ytr)), "test": int(len(yte))},
            "oof_2025": evaluate(ids25, dec_tr, probs_tr, gold, rr_pick, rr_raw), "oof_all": evaluate(tr, dec_tr, probs_tr, gold, rr_pick, rr_raw),
            "test_2026": evaluate(te, dec_te, probs_te, gold, rr_pick, rr_raw), "seconds": elapsed()}
    with open(os.path.join(OUT, "pm_summary.json"), "w") as f:
        json.dump(summ, f, indent=1)
    for pop in ("oof_2025", "test_2026"):
        r = summ[pop]; log("== %s (n %d)" % (pop, r["cves"]))
        for m in M:
            x = r["per_metric"][m]
            log("  %-2s pm acc %.4f cov95 %.4f | head acc %.4f cov95 %.4f | gold reranker pick acc %.4f" % (
                m, x["pm_rerank"]["acc"], x["pm_rerank"]["coverage_at_0.95"], x["head"]["acc"], x["head"]["coverage_at_0.95"], x["gold_reranker_pick_acc"]))
        log("  composed", json.dumps(r["composed"]))


if __name__ == "__main__":
    main(sys.argv[1:])
