"""Source-family experts, level 1, for the gold reranker (2026-10-09 from rerank_experts_fast.py fc707dac; model cache,
size-aware scheduling, tree curve and kept scores 2026-10-18; pinned pools 2026-10-24).

Router (common.route): kernel, vuldb, github, wordpress, mitre by assigner; every other assigner with >= MIN_FAM CVEs its own family
'a:<assigner>'; the rest 'residual', which gets its own expert. Each expert = a LightGBM lambdarank picker + a LightGBM binary
confidence (common.lgb_params, seed RR_LGB_SEED or SEED) trained on its family's CVEs plus an equal-size seeded sample of the others
(common.training_pools). CVE folds: common.cve_folds. Outer fits only: for fold f, train on the expert's CVEs outside f, score the
family's CVEs in f; pick = ranker argmax, confidence = binary probability of the pick. Lines: for fold f, the 95% line of the other
folds' CVEs within the family (common.other_fold_answer), applied to f.
Scheduling: the large families (base five + residual) first on RR_BIG workers x threads, then the assigner families on RR_SMALL (both
default 3x8); pools from cpu_layout.pool (pinned when the chain sets a layout). Thread count does not change predictions. Each fit is
scored at every RR_TREES count (num_iteration=k; no early stopping, so identical to a k-tree fit); the per-CVE file and summary use the
full count. Picker label: common.rank_labels (RR_RANK_LABEL, default the graded label; the binary confidence model trains on the
exact label). RR_DROP=<JSON list file> removes columns before fitting. RR_CACHE: modelcache.py.
Writes OUTDIR/experts_<tag>.json, _cves.jsonl.gz (per CVE: id, family, fold, year, expert_ok, expert_raw, answered, picked and runner-up
candidate offsets, candidate count), _scores.npz (every candidate's classifier and ranker scores), _curve.json/.npz (every tree count),
and OUTDIR/global_stub_<tag>_cves.jsonl.gz (id, split, year, fold) for the spec and lines stages.
Usage: python analysis/reranker/gold/experts.py OUTDIR FEATURES_NPZ CANDIDATES_NPY META LABELS TAG [MIN_FAM]   (RR_JOBS threads, default 8)"""
import collections, gzip, hashlib, json, os, sys, time

import numpy as np

from analysis.reranker.gold import cpu_layout, modelcache
from analysis.reranker.gold.common import (BASE_EXPERTS, SEED, assigners, cve_folds, expert_table, ignore_sigint, lgb_params, log,
                                           other_fold_answer, pick_rows, rank_labels, read_labels, route, training_pools)

_W = {}  # state the forked fit workers read


def fit_job(job):
    F, f, nth = job; W = _W; P = dict(W["params"], n_jobs=nth); t1 = time.time()
    tr = W["trrow"][F] & (W["fold"] != f); te = W["famrow"][F] & (W["fold"] == f)
    Xtr, ytr, Xte = W["X"][tr], W["y"][tr], W["X"][te]; _, cnt = np.unique(W["grp"][tr], return_counts=True)
    pb, sb = modelcache.predict("bin", True, Xtr, ytr, None, P, W["cat"], Xte, __file__, W["trees"])
    pr, sr = modelcache.predict("rank", False, Xtr, W["yr"][tr], cnt, P, W["cat"], Xte, __file__, W["trees"])
    return F, f, np.flatnonzero(te), pb, pr, time.time() - t1, (sb, sr)


def main(argv):
    OUTD, FEAT, CANDF, META, LAB, TAG = argv[:6]; MIN_FAM = int(argv[6]) if len(argv) > 6 else 1000; t0 = time.time()
    T = expert_table(FEAT, os.environ.get("RR_DROP")); ids, ntr, X, y, grp, starts = T["ids"], T["ntr"], T["X"], T["y"], T["grp"], T["starts"]
    N = len(ids); cve_fold = cve_folds(N)
    params = lgb_params(int(os.environ.get("RR_JOBS", "8")), seed=int(os.environ.get("RR_LGB_SEED", SEED)))
    trees = sorted(int(t) for t in os.environ.get("RR_TREES", str(params["n_estimators"])).split(","))
    if trees[-1] != params["n_estimators"] or trees[0] <= 0:
        raise SystemExit("RR_TREES must be positive and end at the full tree count")
    big = set(BASE_EXPERTS + ["residual"])
    big_p, big_t = map(int, os.environ.get("RR_BIG", "3x8").split("x")); small_p, small_t = map(int, os.environ.get("RR_SMALL", "3x8").split("x"))
    fam, EXPERTS = route(ids, assigners(META), MIN_FAM); train_cves = training_pools(fam, EXPERTS); famg = fam[grp]
    idset = set(ids); lab, _, pub = read_labels(LAB, idset); yr = rank_labels(y, grp, ids, {c: lab[c][1] for c in ids if c in lab}, CANDF)
    _W.update(X=X, y=y, yr=yr, grp=grp, fold=cve_fold[grp], cat=[X.shape[1] - 2, X.shape[1] - 1], params=params, trees=trees,
              trrow={F: train_cves[F][grp] for F in EXPERTS}, famrow={F: famg == F for F in EXPERTS})
    del famg
    log("rows", len(y), "cves", N, "families", dict(collections.Counter(fam)), "expert training cves", {F: int(train_cves[F].sum()) for F in EXPERTS})
    year = np.array([pub[c][:4] if c in pub else "?" for c in ids]); split = np.array(["train"] * ntr + ["val"] * (N - ntr))
    with gzip.open(f"{OUTD}/global_stub_{TAG}_cves.jsonl.gz", "wt") as fo:
        for i, c in enumerate(ids):
            fo.write(json.dumps({"id": c, "split": str(split[i]), "year": str(year[i]), "fold": int(cve_fold[i])}) + "\n")
    NK = len(trees); KF = trees.index(params["n_estimators"])
    EOK = np.zeros((NK, N), bool); ERAW = np.full((NK, N), np.nan); PROW = np.full((NK, N), -1); RROW = np.full((NK, N), -1)
    seen = np.zeros(N, bool); fit_sec = {}; cache_stats = collections.Counter(); SPB = np.full(len(y), np.nan); SPR = np.full(len(y), np.nan)
    jobs = sorted([(F, f) for F in EXPERTS for f in range(5)], key=lambda j: -int(train_cves[j[0]].sum()))  # largest fits first
    for pj, n_p, n_t in [([j for j in jobs if j[0] in big], big_p, big_t), ([j for j in jobs if j[0] not in big], small_p, small_t)]:
        log("phase", len(pj), "jobs,", n_p, "procs x", n_t, "threads")
        pool = cpu_layout.pool(n_p, n_t, ignore_sigint)
        try:
            for F, f, te_rows, PB, PR, sec, cst in pool.imap_unordered(fit_job, [(F, f, n_t) for F, f in pj]):
                fit_sec[f"{F}|{f}"] = round(sec, 2); cache_stats.update(cst); SPB[te_rows] = PB[KF]; SPR[te_rows] = PR[KF]
                for ki in range(NK):
                    for c_, ok, raw, prow, runner in pick_rows(te_rows, grp, starts, y, PR[ki], PB[ki]):
                        EOK[ki, c_] = ok; ERAW[ki, c_] = raw; PROW[ki, c_] = prow; seen[c_] = True
                        if runner is not None:
                            RROW[ki, c_] = runner
                log("done", F, f, round(sec, 1), "s", *cst)
            pool.close(); pool.join()
        finally:
            pool.terminate()
    if np.isnan(SPB).any() or not seen.all():
        raise SystemExit("CVEs or candidate rows without an expert score")
    np.savez_compressed(f"{OUTD}/experts_{TAG}_scores.npz", ids=np.array(ids), grp=grp, y=y, classifier=SPB, ranker=SPR, family=fam)
    CANS = np.zeros((NK, N), bool)
    for ki in range(NK):
        for F in EXPERTS:
            CANS[ki] |= other_fold_answer(ERAW[ki], EOK[ki], cve_fold, fam == F)
    eok, eraw, ans = EOK[KF], ERAW[KF], CANS[KF]

    def block(m):
        a = ans & m
        return {"cves": int(m.sum()), "C": {"pick": round(float(eok[m].mean()), 4), "answered": round(float(a.sum() / m.sum()), 4),
                                            "accuracy_answered": round(float(eok[a].mean()), 4) if a.any() else None}}
    allm = np.ones(N, bool); yg = np.array([y_ if y_ >= "2016" else "<=2015" for y_ in year])
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    res = {"script_sha256": own, "features": FEAT, "labels": LAB, "tag": TAG,
           "families": dict(collections.Counter(fam)), "expert_training_cves": {F: int(train_cves[F].sum()) for F in EXPERTS},
           "min_fam": MIN_FAM, "variants": {"C": "level-1 experts, per-family lines"},
           "overall": block(allm), "by_family": {F: block(fam == F) for F in EXPERTS},
           "by_year": {y_: block(yg == y_) for y_ in sorted(set(yg))}, "seconds": round(time.time() - t0)}
    with open(f"{OUTD}/experts_{TAG}.json", "w") as f:
        json.dump(res, f, indent=1)
    with gzip.open(f"{OUTD}/experts_{TAG}_cves.jsonl.gz", "wt") as fo:
        for i, c in enumerate(ids):
            fo.write(json.dumps({"id": c, "family": fam[i], "fold": int(cve_fold[i]), "year": str(year[i]), "expert_ok": bool(eok[i]), "expert_raw": float(eraw[i]),
                                 "answered": {"C": bool(ans[i])}, "pick_row": int(PROW[KF][i]), "runner_row": int(RROW[KF][i]),
                                 "n_cand": int(starts[i + 1] - starts[i])}) + "\n")

    def cblock(ki, msk):
        a_ = CANS[ki] & msk
        return {"cves": int(msk.sum()), "exact": float(EOK[ki][msk].mean()), "answered": float(a_.sum() / msk.sum()),
                "accuracy_answered": float(EOK[ki][a_].mean()) if a_.any() else None}
    curve = {"script_sha256": own, "trees": trees, "drop": T["drop"], "n_features": int(X.shape[1]), "big": [big_p, big_t],
             "small": [small_p, small_t], "fit_seconds_by_job": fit_sec, "cache": dict(cache_stats), "cache_dir": modelcache.CACHE,
             "fit_seconds_sum": round(sum(fit_sec.values()), 1),
             "points": [{"trees": kt, "overall": cblock(ki, allm), "by_family": {F: cblock(ki, fam == F) for F in EXPERTS}} for ki, kt in enumerate(trees)]}
    with open(f"{OUTD}/experts_{TAG}_curve.json", "w") as f:
        json.dump(curve, f, indent=1)
    np.savez_compressed(f"{OUTD}/experts_{TAG}_curve.npz", ids=np.array(ids), trees=np.array(trees), ok=EOK, raw=ERAW, answered=CANS,
                        pick_row=PROW, runner_row=RROW)
    for p_ in curve["points"]:
        print("curve", p_["trees"], json.dumps(p_["overall"]), flush=True)
    for k in ["overall"] + EXPERTS:
        b = res["overall"] if k == "overall" else res["by_family"][k]
        print(f"{k[:40]:40s} n={b['cves']:6d} C: ans {b['C']['answered']:.4f} acc {b['C']['accuracy_answered']}", flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
