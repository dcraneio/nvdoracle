"""Gold reranker table (2026-10-14 from rerank_crossfit.py 26c3b557, speed work 2026-10-18 and 2026-10-24).

Gold layout: every labeled CVE of the split's train list is a row CVE, with the encoder probabilities of the cross-fit fold model that
never trained on it (RUNDIR/final/heldout_<PREC>/); there is no val split. Candidates and the 134 base columns: features.py. Neighbour
and family columns of a CVE come from CVEs outside its own fold; the recent-practice (rec_) family statistics use the CVEs NVD scored
in REC_YEAR.
Parallel: the neighbour search runs as (fold, 1000-query block) jobs on one process per physical core (capped by memory, cpu_layout
.nb_procs); the five fold family tables on one process per fold; the candidate rows over contiguous chunks of the row CVEs on one
process per physical core (RR_TABLE_PROCS overrides), joined in order. The neighbours are cached in NB_CACHE_DIR (default
OUTDIR/nb_cache) under a hash of the pool ids, descriptions, folds, products, row CVEs, gold vectors and search settings; the TF-IDF
matrix is built only when the search runs.
Writes OUTDIR/features_one.npz (uncompressed: Xtrain, ytrain, gtrain, empty val arrays, names, train_ids), OUTDIR/candidates.npy (int8,
one row per table row: each metric's value index in VALUES order) and OUTDIR/summary.json.
Usage: python analysis/reranker/gold/table.py OUTDIR RUNDIR[,RUNDIR...] PREC SPLIT_JSON SECTIONS_FACTS REC_YEAR LABELS META CNA_ASOF [QUICK]
  PREC = bf16 | fp32; SECTIONS_FACTS = *.secfacts.pkl (secfacts.py); QUICK = N subsamples N row CVEs (test only)."""
import collections, hashlib, json, os, pickle, sys, time

import numpy as np

from analysis.reranker.gold import cpu_layout, features, secfacts
from analysis.reranker.gold.common import CODE, M, NN, SEED, fork_pool, jsonl, log, read_cna, read_labels, read_meta, sha256_file

_W = {}  # state the forked workers read (set before each pool forks)


def _nb_block(job):
    """one 1000-query block of one fold against that fold's pool"""
    f, s = job; q, Xq, pool_ix, XppT, pprod_f, pool_gold_f = _W["nbp"][f]
    S = (Xq[s:s + 1000] @ XppT).toarray()
    return features.neighbour_block(q[s:s + 1000], S, _W["prod"], pprod_f, pool_gold_f, pool_ix)


def _fold_stats(f):
    tr_all, fold_of = _W["tr_all"], _W["fold_of"]
    return f, features.fam_stats([c for c in tr_all if fold_of.get(c) != f], _W["gold"], _W["meta"], _W["prod"], _W["era"], _W["rec_year"])


def _rows_chunk(k):
    """candidate rows and candidate value codes for one contiguous chunk of the row CVEs"""
    a, b = _W["bounds"][k]; X, y, n, cv = [], [], [], []
    for c in _W["tr_rows"][a:b]:
        r_, y_, v_ = features.candidate_rows(c, _W["hold"][c], _W["nb"][c], _W["fs"][_W["fold_of"][c]], _W["x"])
        X += r_; y += y_; n.append(len(y_)); cv += [[CODE[m][x] for m, x in zip(M, v)] for v in v_]
    X = np.asarray(X, np.float32)
    if X.ndim != 2 or X.shape[1] != len(features.NAMES):
        raise SystemExit(f"rows of shape {X.shape}, expected {len(features.NAMES)} columns")
    return k, X, np.asarray(y, np.int8), np.asarray(n, np.int64), np.asarray(cv, np.int8)


def _run(pool_n, fn, items):
    pool = fork_pool(pool_n)
    try:
        yield from pool.imap_unordered(fn, items)
        pool.close(); pool.join()
    finally:
        pool.terminate()


def neighbour_key(tr_all, tr_rows, lab, fold_of, prod, gold):
    h = hashlib.sha256()
    for c in tr_all:
        h.update((c + "\x00" + lab[c][0] + "\x00" + str(fold_of.get(c, -1)) + "\x00" + str(prod.get(c)) + "\x01").encode())
    h.update(json.dumps({"rows": tr_rows, "NN": NN, "vec": "tfidf(1,2) sublinear min_df2 max400000 f32", "gold": "pn uses gold vectors"}).encode())
    for c in tr_all:
        h.update(("/".join(gold[c]) + ";").encode())
    return h.hexdigest()


def main(argv):
    OUT, RUNS, PREC, SPLIT, SEC, REC_YEAR, LAB, META, CNA = argv[:9]; RUNS = RUNS.split(","); QUICK = int(argv[9]) if len(argv) > 9 else 0
    os.makedirs(OUT, exist_ok=True); t0 = time.time()
    with open(SPLIT) as f:
        tr_ids = set(json.load(f)["ids"]["train"])
    lab, era, _ = read_labels(LAB, tr_ids); meta = read_meta(META, lab); cna, _ = read_cna(CNA, lab)
    prod, nsec = secfacts.prod_nsec(SEC, lab)
    # cross-fit runs: fold assignment (identical in every run) and each train CVE's held-out probabilities
    fold_of, hold, runinfo, folds = None, {}, [], []
    for rd in RUNS:
        with open(rd + "/manifest.json") as f:
            fr = int(json.load(f)["resolved_config"]["cv_fold"])
        a = {r["id"]: r["fold"] for r in jsonl(rd + "/cv_assignment.jsonl.gz")}
        if fold_of is not None and a != fold_of:
            raise SystemExit("fold assignment differs between runs")
        fold_of = a; hp = rd + "/final/heldout_%s/heldout_preds.jsonl.gz" % PREC
        for r in jsonl(hp):
            if fold_of[r["id"]] != fr:
                raise SystemExit(f"{hp}: {r['id']} is not in fold {fr}")
            hold[r["id"]] = r["metric_probs"]
        hs = sha256_file(hp); folds.append(fr)
        # gold has no val split: val_file repeats the held-out file, as the summary has always recorded
        runinfo.append({"run": rd, "fold": fr, "heldout_file": hp, "val_file": hp, "heldout_sha256": hs, "val_sha256": hs})
    FOLDS = sorted(set(folds))
    tr_all = sorted(c for c in tr_ids if c in lab)  # neighbour / family pool
    tr_rows = sorted(hold)                         # row CVEs
    if QUICK:
        tr_rows = sorted(np.random.RandomState(SEED).choice(tr_rows, min(QUICK, len(tr_rows)), replace=False).tolist())
    gold = {c: lab[c][1] for c in tr_all}
    log("loaded: folds", FOLDS, "train rows", len(tr_rows), "val", 0, "pool", len(tr_all))
    _W.update(tr_all=tr_all, fold_of=fold_of, gold=gold, meta=meta, prod=prod, era=era, rec_year=REC_YEAR)
    # neighbours: cached under a hash of everything the search reads
    nb_dir = os.environ.get("NB_CACHE_DIR", os.path.join(OUT, "nb_cache")); os.makedirs(nb_dir, exist_ok=True)
    nb_file = os.path.join(nb_dir, "nb_%s.pkl" % neighbour_key(tr_all, tr_rows, lab, fold_of, prod, gold)[:24])
    P = int(os.environ.get("RR_TABLE_PROCS", str(cpu_layout.physical_cores())))
    have_nb = os.path.exists(nb_file); NB = {}
    if have_nb:
        with open(nb_file, "rb") as f:
            NB = pickle.load(f)
        log("neighbours from cache", nb_file)
    else:
        Xp = features.vectorizer().fit_transform([lab[c][0] for c in tr_all]); log("tf-idf built")
        pidx = {c: i for i, c in enumerate(tr_all)}; pfold = np.array([fold_of.get(c, -1) for c in tr_all]); nbp = {}
        for f in FOLDS:
            q = [c for c in tr_rows if fold_of[c] == f]; pool_ix = np.flatnonzero(pfold != f); pool_ids = [tr_all[j] for j in pool_ix]
            nbp[f] = (q, Xp[[pidx[c] for c in q]], pool_ix, Xp[pool_ix].T, features.product_index(pool_ids, prod), [gold[c] for c in pool_ids])
        _W["nbp"] = nbp; PN = min(P, cpu_layout.nb_procs())  # memory-capped: each worker holds one block's similarity rows
        for nb in _run(PN, _nb_block, [(f, s) for f in FOLDS for s in range(0, len(nbp[f][0]), 1000)]):
            NB.update(nb)
        del _W["nbp"]; log("neighbours searched,", len(NB), "queries on", PN, "processes")
    FS = {}
    for f, st in _run(len(FOLDS), _fold_stats, FOLDS):
        FS[f] = st; log("train fold", f, "families", sum(fold_of[c] == f for c in tr_rows))
    if not have_nb:
        tmp = nb_file + f".tmp{os.getpid()}"
        with open(tmp, "wb") as f:
            pickle.dump(NB, f, protocol=4)
        os.replace(tmp, nb_file); log("neighbours cached", nb_file)
    srcs = collections.Counter(meta.get(c, ("", ""))[0] for c in tr_all); cwes = collections.Counter(meta.get(c, ("", "none"))[1] for c in tr_all)
    x = {"gold": gold.get, "pool_gold": [gold[c] for c in tr_all], "cna": cna, "desc_len": lambda c: len(lab[c][0]), "nsec": nsec, "meta": meta,
         "prod": prod, "top_src": {s: i for i, (s, _) in enumerate(srcs.most_common(60))}, "top_cwe": {s: i for i, (s, _) in enumerate(cwes.most_common(60))}}
    nch = min(len(tr_rows), P * 4); edges = np.linspace(0, len(tr_rows), nch + 1).astype(np.int64)
    _W.update(nb=NB, fs=FS, hold=hold, tr_rows=tr_rows, x=x, bounds=list(zip(edges[:-1], edges[1:])))
    parts = [None] * nch
    for k, *part in _run(P, _rows_chunk, range(nch)):
        parts[k] = part
    Xt = np.concatenate([p[0] for p in parts]); yt = np.concatenate([p[1] for p in parts])
    gt = np.repeat(np.arange(len(tr_rows), dtype=np.int64), np.concatenate([p[2] for p in parts])); cands = np.concatenate([p[3] for p in parts])
    del parts; _W.clear()
    log("train features", Xt.shape, "|", nch, "chunks on", P, "processes")
    gstart = np.r_[0, np.flatnonzero(np.diff(gt)) + 1]
    if cands.shape != (len(yt), 8) or len(gstart) != len(tr_rows) or not np.array_equal(gt[gstart], np.arange(len(tr_rows))):
        raise SystemExit("candidate rows are not grouped one block per row CVE")
    names = features.NAMES
    np.save(os.path.join(OUT, "candidates.npy"), cands)
    np.savez(os.path.join(OUT, "features_one.npz"), Xtrain=Xt, ytrain=yt, gtrain=gt, Xval=np.zeros((0, len(names)), np.float32), yval=np.zeros(0, np.int8),
             gval=np.zeros(0, np.int64), names=np.array(names), train_ids=np.array(tr_rows), val_ids=np.array([], dtype=str), val_fold=np.zeros(0, np.int64))
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    summary = {"script_sha256": own, "precision": PREC, "quick": QUICK, "runs": runinfo, "folds_present": FOLDS,
               "labels": LAB, "split": SPLIT, "sections": SEC, "rec_year": REC_YEAR, "n_columns": len(names), "train_rows": len(tr_rows), "val_cves": 0,
               "train_gold_in_candidates": round(float(np.mean(np.maximum.reduceat(yt, gstart))), 4),
               "fold_sizes": dict(collections.Counter(fold_of[c] for c in tr_rows)), "seconds": round(time.time() - t0)}
    with open(os.path.join(OUT, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    log("done", json.dumps({k: summary[k] for k in ("train_rows", "train_gold_in_candidates", "fold_sizes", "seconds")}))


if __name__ == "__main__":
    main(sys.argv[1:])
