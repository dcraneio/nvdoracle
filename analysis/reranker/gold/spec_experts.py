"""Specialized experts: the chosen level-1 experts retrained on the table with the family-specific columns, level-1 results kept
elsewhere (2026-10-10; model cache and kept scores 2026-10-18; pinned pools 2026-10-24).

Families, expert training CVE sets, CVE folds and model settings are the level-1 experts' (experts.py; checked against LEVEL1_CVES);
the only change for the SPEC families is the input table (spec_features.py). Outer fits only: for fold f, train on the expert's CVEs
outside f, score the family's CVEs in f. Lines as in the experts (per family, other folds' 95% line). Variants: L1 = level-1 experts;
S = specialized experts for the SPEC families, level 1 elsewhere. Each CVE records the picked and runner-up candidate offsets of the
locked pick (spec expert for the SPEC families, level 1 otherwise). Picker label: common.rank_labels (RR_RANK_LABEL, default the
graded label; the binary confidence model trains on the exact label). RR_DROP_SPEC=<JSON list file> removes columns before fitting;
RR_CACHE: modelcache.py (kinds specbin / specrank).
Writes OUTDIR/experts_spec_<tag>.json, _cves.jsonl.gz and _scores.npz.
Usage: python analysis/reranker/gold/spec_experts.py OUTDIR SPEC_FEATURES_NPZ CANDIDATES_NPY META LABELS LEVEL1_CVES GLOBAL_CVES TAG
       SPEC_FAMILIES(comma) [MIN_FAM]
  (RR_JOBS threads per fit, default 8; RR_PROCS workers, default cores / threads)"""
import gzip, hashlib, json, os, sys, time

import numpy as np

from analysis.reranker.gold import cpu_layout, modelcache
from analysis.reranker.gold.common import (SEED, assigners, by_id, cve_folds, expert_table, ignore_sigint, lgb_params, log, other_fold_answer,
                                           pick_rows, rank_labels, read_labels, route, training_pools)

_W = {}  # state the forked fit workers read


def fit_job(job):
    F, f = job; W = _W
    tr = W["trrow"][F] & (W["fold"] != f); te = W["famrow"][F] & (W["fold"] == f)
    Xtr, ytr, Xte = W["X"][tr], W["y"][tr], W["X"][te]; _, cnt = np.unique(W["grp"][tr], return_counts=True)
    pb, sb = modelcache.predict("specbin", True, Xtr, ytr, None, W["params"], W["cat"], Xte, __file__)
    pr, sr = modelcache.predict("specrank", False, Xtr, W["yr"][tr], cnt, W["params"], W["cat"], Xte, __file__)
    return F, f, np.flatnonzero(te), pb, pr, (sb, sr)


def main(argv):
    OUTD, FEAT, CANDF, META, LAB, L1, GCVES, TAG, SPECS = argv[:9]; SPEC = SPECS.split(","); MIN_FAM = int(argv[9]) if len(argv) > 9 else 1000
    t0 = time.time()
    jobs_n = int(os.environ.get("RR_JOBS", "8")); procs = int(os.environ.get("RR_PROCS", str(max(1, (os.cpu_count() or 1) // max(jobs_n, 1)))))
    T = expert_table(FEAT, os.environ.get("RR_DROP_SPEC")); ids, X, y, grp, starts = T["ids"], T["X"], T["y"], T["grp"], T["starts"]
    N = len(ids); cve_fold = cve_folds(N); params = lgb_params(jobs_n, seed=int(os.environ.get("RR_LGB_SEED", SEED)))
    fam, EXPERTS = route(ids, assigners(META), MIN_FAM); train_cves = training_pools(fam, EXPERTS)
    if not all(F in EXPERTS for F in SPEC):
        raise SystemExit(f"spec families {SPEC} are not all level-1 experts")
    famg = fam[grp]
    lab, _, _ = read_labels(LAB, set(ids)); yr = rank_labels(y, grp, ids, {c: lab[c][1] for c in ids if c in lab}, CANDF)
    _W.update(X=X, y=y, yr=yr, grp=grp, fold=cve_fold[grp], cat=[X.shape[1] - 2, X.shape[1] - 1], params=params,
              trrow={F: train_cves[F][grp] for F in SPEC}, famrow={F: famg == F for F in SPEC})
    del famg
    l1 = by_id(L1)
    if not all(l1[c]["family"] == fam[i] and l1[c]["fold"] == cve_fold[i] for i, c in enumerate(ids)):
        raise SystemExit("families/folds differ from level 1")
    sp = {r["id"]: r["split"] for r in by_id(GCVES).values()}
    lok = np.array([l1[c]["expert_ok"] for c in ids]); lraw = np.array([l1[c]["expert_raw"] for c in ids])
    sok, sraw = lok.copy(), lraw.copy()
    prow = np.array([l1[c]["pick_row"] for c in ids]); rrow = np.array([l1[c]["runner_row"] for c in ids])
    log("spec families", SPEC, "columns", X.shape[1], "training cves", {F: int(train_cves[F].sum()) for F in SPEC})
    SPB = np.full(len(y), np.nan); SPR = np.full(len(y), np.nan)
    jobs = sorted([(F, f) for F in SPEC for f in range(5)], key=lambda j: -int(train_cves[j[0]].sum()))
    pool = cpu_layout.pool(procs, jobs_n, ignore_sigint)
    try:
        for F, f, te_rows, pb, pr, cst in pool.imap_unordered(fit_job, jobs):
            SPB[te_rows] = pb; SPR[te_rows] = pr
            for c_, ok, raw, pick, runner in pick_rows(te_rows, grp, starts, y, pr, pb):
                sok[c_] = ok; sraw[c_] = raw; prow[c_] = pick
                if runner is not None:
                    rrow[c_] = runner
            log("done", F, f, *cst)
        pool.close(); pool.join()
    finally:
        pool.terminate()
    np.savez_compressed(f"{OUTD}/experts_spec_{TAG}_scores.npz", ids=np.array(ids), grp=grp, y=y, classifier=SPB, ranker=SPR, family=fam)
    ans = {"L1": np.zeros(N, bool), "S": np.zeros(N, bool)}; ok = {"L1": lok, "S": sok}
    for F in sorted(set(fam)):
        ans["L1"] |= other_fold_answer(lraw, lok, cve_fold, fam == F); ans["S"] |= other_fold_answer(sraw, sok, cve_fold, fam == F)
    splt = np.array([sp[c] for c in ids])

    def block(m):
        out = {"cves": int(m.sum())}
        for v in ("L1", "S"):
            a = ans[v] & m
            out[v] = {"pick": round(float(ok[v][m].mean()), 4), "answered": round(float(a.sum() / m.sum()), 4),
                      "accuracy_answered": round(float(ok[v][a].mean()), 4) if a.any() else None}
        return out
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    res = {"script_sha256": own, "features": FEAT, "level1_cves": L1, "tag": TAG, "spec": SPEC,
           "overall": block(np.ones(N, bool)), "by_split": {s: block(splt == s) for s in ("train", "val")},
           "spec_families": {F: block(fam == F) for F in SPEC},
           "spec_families_val": {F: block((fam == F) & (splt == "val")) for F in SPEC}, "seconds": round(time.time() - t0)}
    with open(f"{OUTD}/experts_spec_{TAG}.json", "w") as f:
        json.dump(res, f, indent=1)
    with gzip.open(f"{OUTD}/experts_spec_{TAG}_cves.jsonl.gz", "wt") as fo:
        for i, c in enumerate(ids):
            fo.write(json.dumps({"id": c, "family": fam[i], "fold": int(cve_fold[i]), "spec_ok": bool(sok[i]), "spec_raw": float(sraw[i]),
                                 "answered": {v: bool(ans[v][i]) for v in ans}, "pick_row": int(prow[i]), "runner_row": int(rrow[i])}) + "\n")
    rows = [("overall", res["overall"])] + [(f"split {s}", v) for s, v in res["by_split"].items()] + [(F, res["spec_families"][F]) for F in SPEC] \
        + [(F + " (2025)", res["spec_families_val"][F]) for F in SPEC]
    for k, b in rows:
        print(f"{k:18s} n={b['cves']:6d} " + "  ".join(f"{v}: pick {b[v]['pick']:.4f} ans {b[v]['answered']:.4f} acc {b[v]['accuracy_answered']}" for v in ("L1", "S")), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
