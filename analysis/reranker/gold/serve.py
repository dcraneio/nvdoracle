"""Gold reranker, fit once / score many (2026-10-16; model cache 2026-10-18; speed work 2026-10-24).

fit    fits every family expert once on all training folds (own family + an equal-size seeded sample of the others, common.training_pools;
       lambdarank picker + binary confidence, common.lgb_params; the kernel expert on the spec table) and saves what a new CVE needs: the
       models (models/<expert>_bin.txt, _rank.txt; kernel_spec for the kernel expert), the TF-IDF vectorizer and neighbour pool, the
       family and recent-practice tables, the kernel bug-class tables, the drift-window history, the categorical maps and the family x
       era lines (from the chain's out-of-fold scores: a segment's own 95% line with >= MIN_CELL CVEs, else its family's).
       Picker label: common.rank_labels (RR_RANK_LABEL, default the graded label; the binary model trains on the exact label).
       RR_CACHE: modelcache.py (files serve<kind>_<key>).
score  builds, for a set of CVEs with encoder predictions, the 134 base columns (features.py), the drift columns (windows from the saved
       training history) and the kernel spec columns; predicts with the saved models, applies the lines and writes per-CVE picks.
       --window calendar: windows end LAG days before the CVE's scoring time (as the chain), which can be empty for CVEs scored long
       after the last training label; --window recent: a key's window ends at its latest training label when the calendar window has run
       past it. Labels, when the labels file has them, are used only to report accuracy. The neighbour search runs its query blocks
       on forked workers (cpu_layout.nb_procs, blocks sized by cpu_layout.nb_block); with --nb-out PATH it also writes the search
       for pm_serve.py score --nb-in. The candidate rows are built over contiguous chunks of CVEs on forked workers, joined in order.
Usage:
  python analysis/reranker/gold/serve.py fit OUTDIR LABELS META CNA SECTIONS_FACTS SPLIT_JSON CHAIN_DRIFT_NPZ CHAIN_SPEC_NPZ CHAIN_CANDIDATES_NPY
         L1_CVES THRESH_CVES KERNEL_CLASSES_CVES REC_YEAR
  python analysis/reranker/gold/serve.py score MODELDIR OUT_PREFIX PREDS_JSONL_GZ LABELS META CNA SECTIONS_FACTS KERNEL_CLASSES_CVES|- --window calendar|recent
Environment: RR_JOBS threads per fit (default 8), RR_PROCS fit workers (default 3)."""
import collections, datetime as dt, gzip, json, math, multiprocessing as mp, os, pickle, sys

import numpy as np
import scipy.sparse as sps

from analysis.reranker.gold import cpu_layout, features, modelcache, secfacts
from analysis.reranker.gold.common import (ACC_WIN, DMIN_N, FAMILY, LAG, M, NS, SLOT, WIN, elapsed, era_of, experts_of, fork_pool, ignore_sigint,
                                           jsonl, lgb_params, line95, log, rank_labels, read_cna, read_labels, read_meta, sha256_file, training_pools, vs)

SPEC_MIN_N, MIN_CELL = 10, 1000
DFAMS = ["assigner", "assigner_cwe"]
DRIFT_NAMES = ([f"win_{f}_logn" for f in DFAMS] + [f"win_{f}_share_{m}" for f in DFAMS for m in M]
               + ["acc_logn"] + [f"acc_rate_{m}" for m in M] + [f"acc_support_{m}" for m in M] + ["pub_year"])
JOBS = int(os.environ.get("RR_JOBS", "8")); PROCS = int(os.environ.get("RR_PROCS", "3"))
PARAMS = lgb_params(JOBS)
_W = {}  # state the forked workers read
NB_OUT = None  # score --nb-out PATH: also write the neighbour search for pm_serve.py score --nb-in


def assigner_keys(meta):
    return {"assigner": lambda c: meta.get(c, ("", ""))[0], "assigner_cwe": lambda c: "|".join(meta.get(c, ("", "none")))}


# ---------------------------------------------------------------- score: rows for new CVEs
def _nb_block(s):
    W = _W; bs = W["bs"]; S = (W["Xq"][s:s + bs] @ W["XpT"]).toarray()
    return features.neighbour_block(W["ids"][s:s + bs], S, W["prod"], W["pprod"], W["pool_gold"], with_pos=True)


def neighbours(ids, Xq, S, prod):
    _W.update(Xq=Xq, XpT=S["Xp"].T.tocsr(), ids=ids, prod=prod, pprod=S["pprod"], pool_gold=S["pool_gold"])
    P0 = cpu_layout.nb_procs(); _W["bs"] = bs = cpu_layout.nb_block(len(ids), P0)
    blocks = list(range(0, len(ids), bs)); P = min(len(blocks), P0); NB = {}
    if P > 1 and not mp.current_process().daemon:
        pool = fork_pool(P)
        try:
            for d in pool.imap_unordered(_nb_block, blocks):
                NB.update(d)
            pool.close(); pool.join()
        finally:
            pool.terminate()
    else:
        for s in blocks:
            NB.update(_nb_block(s))
    _W.clear()
    if NB_OUT:  # the per-metric stage's format: (top, similarities, nearest same-product pool position, its similarity)
        with open(NB_OUT, "wb") as f:
            pickle.dump({"key": features.nb_key(S["pool_path"], S["vec"], list(ids)),
                         "nb": {c: (t[0], t[1], None if t[4] is None else int(t[4]), t[3]) for c, t in NB.items()}}, f, protocol=5)
    return {c: t[:4] for c, t in NB.items()}


def _rows_chunk(k):
    W = _W; lo, hi = W["bounds"][k]; X, y, g, C = [], [], [], {}
    for i in range(lo, hi):
        c = W["ids"][i]; r_, y_, C[c] = features.candidate_rows(c, W["probs"][c], W["NB"][c], W["fs"], W["x"])
        X += r_; y += y_; g += [i] * len(y_)
    return k, (np.asarray(X, np.float32) if X else np.zeros((0, len(features.NAMES)), np.float32)), y, g, C


def base_rows(ids, probs, S, lab, meta, cna, prod, nsec):
    """X (rows x 134), y (-1 where the gold vector is unknown), grp, candidates per id"""
    NB = neighbours(ids, S["vec"].transform([lab[c][0] for c in ids]), S, prod)
    x = {"gold": lambda c: lab[c][1], "pool_gold": S["pool_gold"], "cna": cna, "desc_len": lambda c: len(lab[c][0]), "nsec": nsec, "meta": meta,
         "prod": prod, "top_src": S["top_src"], "top_cwe": S["top_cwe"]}
    X, y, g, CANDS = [], [], [], {}
    P = cpu_layout.physical_cores()
    if P >= 2 and len(ids) >= 2000 and not mp.current_process().daemon:
        # contiguous chunks on forked workers, joined in order: the same rows in the same order (as pm_rows.rows_for_par)
        nch = min(len(ids), P * 4); e = np.linspace(0, len(ids), nch + 1).astype(np.int64)
        _W.update(ids=ids, probs=probs, NB=NB, fs=S["fam_stats"], x=x, bounds=list(zip(e[:-1], e[1:]))); parts = [None] * nch
        pool = fork_pool(P)
        try:
            for k, *r in pool.imap_unordered(_rows_chunk, range(nch)):
                parts[k] = r
            pool.close(); pool.join()
        finally:
            pool.terminate(); _W.clear()
        for Xc, yc, gc, Cc in parts:
            y += yc; g += gc; CANDS.update(Cc)
        X = np.concatenate([p[0] for p in parts])
    else:
        for i, c in enumerate(ids):
            r_, y_, CANDS[c] = features.candidate_rows(c, probs[c], NB[c], S["fam_stats"], x)
            X += r_; y += y_; g += [i] * len(y_)
        X = np.asarray(X, np.float32)
    if X.shape[1] != len(features.NAMES):
        raise SystemExit(f"rows of {X.shape[1]} columns, expected {len(features.NAMES)}")
    return X, np.asarray(y, np.int8), np.asarray(g, np.int64), CANDS


def drift_rows(ids, CANDS, starts, S, meta, cna, tsc, pub, wmode):
    """the drift columns (drift.py's), windows drawn from the saved training history"""
    H = S["drift"]; N = len(ids); keyf = assigner_keys(meta); tmax_all = H["t_max"]

    def window(tk, cum, t_end, W):
        lo = np.searchsorted(tk, t_end - W * 24, side="left"); hi = np.searchsorted(tk, t_end, side="left"); return hi - lo, cum[hi] - cum[lo]
    win_n = {f: np.zeros(N) for f in DFAMS}; win_cnt = {f: np.zeros((N, NS), np.float32) for f in DFAMS}
    acc_n = np.zeros(N); acc_k = np.zeros((N, 8))
    for i, c in enumerate(ids):
        t = tsc.get(c)
        if t is None:
            t = tmax_all + LAG * 24  # unscored CVE: the window is the most recent decisions
        for f in DFAMS:
            h = H["win"][f].get(keyf[f](c))
            if h is None:
                continue
            tk, cum = h; t_end = t - LAG * 24
            if wmode == "recent" and tk[-1] < t_end:
                t_end = tk[-1] + 1e-6
            win_n[f][i], win_cnt[f][i] = window(tk, cum, t_end, WIN)
        if c in cna:
            h = H["acc"].get(keyf["assigner"](c))
            if h is not None:
                tk, cum = h; t_end = t - LAG * 24
                if wmode == "recent" and tk[-1] < t_end:
                    t_end = tk[-1] + 1e-6
                acc_n[i], acc_k[i] = window(tk, cum, t_end, ACC_WIN)
    Z = np.full((int(starts[-1]), len(DRIFT_NAMES)), np.nan, np.float32)
    for i, c in enumerate(ids):
        a = starts[i]; rate = np.where(acc_n[i] >= DMIN_N, acc_k[i] / max(acc_n[i], 1), np.nan) if c in cna else np.full(8, np.nan)
        base = [math.log1p(win_n[f][i]) for f in DFAMS]; cv = cna.get(c); py = float(int(pub[c][:4] or 0))
        acc_cols = [math.log1p(acc_n[i]) if c in cna else np.nan] + list(rate)  # the same for every candidate of this CVE
        for k, v in enumerate(CANDS[c]):
            row = list(base)
            for f in DFAMS:
                n = win_n[f][i]; cnt = win_cnt[f][i]; row += [float(cnt[SLOT[(m, x)]] / n) if n >= DMIN_N else np.nan for m, x in zip(M, v)]
            row += acc_cols
            row += [(rate[j] if v[j] == cv[j] else 1 - rate[j]) if cv is not None and not np.isnan(rate[j]) else np.nan for j in range(8)]
            row += [py]; Z[a + k] = row
    return Z


def spec_rows(ids, CANDS, starts, S, fam_of, kcls):
    """the spec columns in the chain's spec-table order (S['spec_cols']); only the kernel spec1 group is filled"""
    T = S["kernel_tables"]; sc = S["spec_cols"]; Z = np.full((int(starts[-1]), len(sc)), np.nan, np.float32)
    spec1 = [i for i, n_ in enumerate(sc) if n_.startswith("spec1")]
    if len(spec1) != 10:
        raise SystemExit("model state: expected 10 spec1 columns")
    for i, c in enumerate(ids):
        if fam_of[c] != "kernel":
            continue
        k = kcls.get(c, "none"); n = T["nn"].get(k, 0); a, b = starts[i], starts[i + 1]; Z[a:b, spec1[0]] = math.log1p(n)
        if n < SPEC_MIN_N:
            continue
        for j, v in enumerate(CANDS[c]):
            Z[a + j, spec1[1:9]] = [T["cnt"][k][SLOT[(m, x)]] / n for m, x in zip(M, v)]; Z[a + j, spec1[9]] = T["ex"][k].get(v, 0) / n
    return Z


def score(args):
    MD, OUTP, PREDS, LAB, META, CNA, SECT, KC, wmode = args
    import lightgbm as lgb
    with open(os.path.join(MD, "state.pkl"), "rb") as f:
        S = pickle.load(f)
    S["pool_path"] = os.path.join(MD, "pool_tfidf.npz"); S["Xp"] = sps.load_npz(S["pool_path"])
    probs = {r["id"]: r["metric_probs"] for r in jsonl(PREDS)}
    ids = sorted(probs); want = set(ids)
    lab, era, pub = read_labels(LAB, want); meta = read_meta(META, want); cna, tsc = read_cna(CNA, want); prod, nsec = secfacts.prod_nsec(SECT, want)
    kcls = {r["id"]: r["class"] for r in jsonl(KC)} if KC != "-" else {}
    ids = [c for c in ids if c in lab]; log("scoring", len(ids), "cves")
    have = set(S["experts"]); fam_of = {}
    for c in ids:
        F = FAMILY.get(meta.get(c, ("", ""))[0]) or ("a:" + meta.get(c, ("", ""))[0]); fam_of[c] = F if F in have else "residual"
    X, y, g, CANDS = base_rows(ids, probs, S, lab, meta, cna, prod, nsec); starts = np.r_[0, np.flatnonzero(np.diff(g)) + 1, len(g)]
    Z = drift_rows(ids, CANDS, starts, S, meta, cna, tsc, pub, wmode); Xd = np.hstack([X[:, :-2], Z, X[:, -2:]])
    Zs = spec_rows(ids, CANDS, starts, S, fam_of, kcls); Xs = np.hstack([Xd[:, :-2], Zs, Xd[:, -2:]])
    log("rows", Xd.shape)
    byfam = collections.defaultdict(list); PT = cpu_layout.physical_cores()  # predictions are per row: threads do not change them
    for i, c in enumerate(ids):
        byfam[fam_of[c]].append(i)
    pick, ru, raw, src = {}, {}, {}, {}
    for F, idx in byfam.items():
        rows = np.concatenate([np.arange(starts[i], starts[i + 1]) for i in idx]); XX = Xs if F == "kernel" else Xd; Fm = "kernel_spec" if F == "kernel" else F
        pb = lgb.Booster(model_file=os.path.join(MD, "models", Fm + "_bin.txt")).predict(XX[rows], num_threads=PT)
        pr = lgb.Booster(model_file=os.path.join(MD, "models", Fm + "_rank.txt")).predict(XX[rows], num_threads=PT); pos = 0
        for i in idx:
            n = starts[i + 1] - starts[i]; o = np.argsort(-pr[pos:pos + n], kind="stable"); j = int(o[0]); c = ids[i]
            pick[c] = CANDS[c][j]; ru[c] = CANDS[c][int(o[1])] if n > 1 else None; raw[c] = float(pb[pos + j])
            src[c] = "kernel_spec" if F == "kernel" else "level1"; pos += n
    stats = collections.Counter()
    with gzip.open(OUTP + "_cves.jsonl.gz", "wt") as fo:
        for i, c in enumerate(ids):
            F = fam_of[c]; E = era_of(pub[c][:4]); ln, how, _ = S["lines"].get(F + "|" + E, (S["family_lines"].get(F, float("inf")), "family(no segment)", 0))
            gold_c = lab[c][1]; ok = (pick[c] == gold_c) if gold_c else None; ans = raw[c] >= ln
            rec = {"id": c, "family": F, "era": E, "published": pub[c][:10], "pick": vs(pick[c]), "runner_up": vs(ru[c]), "raw": raw[c], "line": ln, "line_from": how,
                   "answered": bool(ans), "pick_source": src[c], "n_cand": int(starts[i + 1] - starts[i]), "nvd": vs(gold_c) if gold_c else None, "ok": ok,
                   "gold_in_candidates": bool(gold_c in CANDS[c]) if gold_c else None}
            fo.write(json.dumps(rec) + "\n"); stats["n"] += 1; stats["answered"] += ans
            if ok is not None:
                stats["labeled"] += 1; stats["ok"] += ok; stats["ans_ok"] += ans and ok; stats["ans_labeled"] += ans
    with open(os.path.join(MD, "fit.json")) as f:
        fitted = json.load(f)["fitted_utc"]
    summ = {"script_sha256": sha256_file(os.path.abspath(__file__)), "model_dir": MD, "fit": fitted, "window": wmode,
            "preds": PREDS, "preds_sha256": sha256_file(PREDS), "cves": stats["n"], "answered": round(stats["answered"] / stats["n"], 4),
            "labeled": stats["labeled"], "pick_exact": round(stats["ok"] / stats["labeled"], 4) if stats["labeled"] else None,
            "accuracy_on_answered": round(stats["ans_ok"] / stats["ans_labeled"], 4) if stats["ans_labeled"] else None, "seconds": elapsed()}
    with open(OUTP + ".json", "w") as f:
        json.dump(summ, f, indent=1)
    print(json.dumps(summ, indent=1))


# ---------------------------------------------------------------- fit
def fit_job(job):
    F, which, idx, outdir = job; X = _W[which][idx]; y = _W["y"][idx]; yr = _W["yr"][idx]; cat = [X.shape[1] - 2, X.shape[1] - 1]
    _, cnt = np.unique(_W["grp"][idx], return_counts=True)
    got = [modelcache.save_model_file("bin", True, X, y, None, PARAMS, cat, os.path.join(outdir, F + "_bin.txt"), __file__, prefix="serve"),
           modelcache.save_model_file("rank", False, X, yr, cnt, PARAMS, cat, os.path.join(outdir, F + "_rank.txt"), __file__, prefix="serve")]
    return F, len(y), got


def drift_history(hist_ids, t, gold, meta, cna):
    """per assigner / assigner+CWE key: sorted scoring times and cumulative one-hot NVD values; per assigner: sorted times of its CNA-vector
    CVEs and cumulative per-metric agreement of NVD with the CNA"""
    keyf = assigner_keys(meta); onehot = np.zeros((len(hist_ids), NS), np.float32)
    for i, c in enumerate(hist_ids):
        for m, v in zip(M, gold[c]):
            onehot[i, SLOT[(m, v)]] = 1
    drift = {"win": {}, "acc": {}, "t_max": float(t.max())}
    for f in DFAMS:
        by = collections.defaultdict(list)
        for i, c in enumerate(hist_ids):
            by[keyf[f](c)].append(i)
        for k, ix in by.items():
            ix = np.array(ix); o = ix[np.argsort(t[ix], kind="stable")]
            drift["win"].setdefault(f, {})[k] = (t[o], np.vstack([np.zeros((1, NS), np.float32), np.cumsum(onehot[o], 0)]))
    by = collections.defaultdict(list)
    for i, c in enumerate(hist_ids):
        if c in cna:
            by[keyf["assigner"](c)].append(i)
    for k, ix in by.items():
        ix = np.array(ix); o = ix[np.argsort(t[ix], kind="stable")]
        agree = np.array([[cna[hist_ids[i]][j] == gold[hist_ids[i]][j] for j in range(8)] for i in o], np.float32)
        drift["acc"][k] = (t[o], np.vstack([np.zeros((1, 8), np.float32), np.cumsum(agree, 0)]))
    return drift


def fit(args):
    OUT, LAB, META, CNA, SECT, SPLIT, CDRIFT, CSPEC, CANDF, L1, TH, KC, REC_YEAR = args
    os.makedirs(os.path.join(OUT, "models"), exist_ok=True)
    with open(SPLIT) as f:
        tr_ids = set(json.load(f)["ids"]["train"])
    lab, era, _ = read_labels(LAB, tr_ids); tr_all = sorted(c for c in tr_ids if c in lab)
    meta = read_meta(META, tr_ids); cna, tsc = read_cna(CNA, tr_ids); prod, _ = secfacts.prod_nsec(SECT, tr_ids)
    gold = {c: lab[c][1] for c in tr_all}; log("inputs read: pool", len(tr_all))
    vec = features.vectorizer(); Xp = vec.fit_transform([lab[c][0] for c in tr_all]); pprod = features.product_index(tr_all, prod)
    FS = features.fam_stats(tr_all, gold, meta, prod, era, REC_YEAR)
    srcs = collections.Counter(meta.get(c, ("", ""))[0] for c in tr_all); cwes = collections.Counter(meta.get(c, ("", "none"))[1] for c in tr_all)
    log("pool, neighbours, family tables built")
    hist_ids = [c for c in tr_all if c in tsc]
    drift = drift_history(hist_ids, np.array([tsc[c] for c in hist_ids]), gold, meta, cna); log("drift history built")
    # families, kernel tables, lines
    l1 = {r["id"]: r["family"] for r in jsonl(L1)}; EXPERTS = experts_of(l1.values())
    kcls = {r["id"]: r["class"] for r in jsonl(KC)}
    KT = {"cnt": collections.defaultdict(lambda: np.zeros(NS)), "ex": collections.defaultdict(collections.Counter), "nn": collections.Counter()}
    for c in tr_all:
        if l1.get(c) != "kernel":
            continue
        k = kcls.get(c, "none"); KT["nn"][k] += 1; KT["ex"][k][gold[c]] += 1
        for m, v in zip(M, gold[c]):
            KT["cnt"][k][SLOT[(m, v)]] += 1
    KT = {"cnt": dict(KT["cnt"]), "ex": dict(KT["ex"]), "nn": dict(KT["nn"])}
    seg = collections.defaultdict(list); famall = collections.defaultdict(list)
    for r in jsonl(TH):
        seg[(r["family"], r["era"])].append((r["raw"], r["ok"])); famall[r["family"]].append((r["raw"], r["ok"]))

    def line(pairs):
        return float(line95(np.array([p[0] for p in pairs]), np.array([p[1] for p in pairs])))
    LINE = {F + "|" + E: ((line(p), "segment", len(p)) if len(p) >= MIN_CELL else (line(famall[F]), "family", len(p))) for (F, E), p in seg.items()}
    FLINE = {F: line(p) for F, p in famall.items()}
    # experts: fit on the chain's tables (train rows only), same pools as the chain
    d = np.load(CDRIFT, allow_pickle=True); names = list(d["names"])
    if names != features.NAMES[:-2] + DRIFT_NAMES + features.NAMES[-2:]:
        raise SystemExit("chain drift table columns differ from this module's column builder")
    tid = [str(x) for x in d["train_ids"]]; X = d["Xtrain"]; y = d["ytrain"].astype(int); grp = d["gtrain"].astype(np.int64)
    cs = np.load(CSPEC, allow_pickle=True); snames = list(cs["names"])
    if [str(x) for x in cs["train_ids"]] != tid:
        raise SystemExit("chain spec table rows differ from the drift table's")
    spec_cols = [i for i, n_ in enumerate(snames) if n_.startswith("spec")]
    if [n_ for n_ in snames if not n_.startswith("spec")] != names:
        raise SystemExit("chain spec table base columns differ from the drift table's")
    Xspec = np.hstack([X[:, :-2], cs["Xtrain"][:, spec_cols], X[:, -2:]])
    fam = np.array([l1[c] for c in tid], dtype=object); pools = training_pools(fam, EXPERTS); jobs = []
    for F in EXPERTS:
        idx = np.flatnonzero(pools[F][grp]); jobs.append((F, "X", idx, os.path.join(OUT, "models")))
        if F == "kernel":
            jobs.append(("kernel_spec", "Xspec", idx, os.path.join(OUT, "models")))
    _W.update(X=X, Xspec=Xspec, y=y, yr=rank_labels(y, grp, tid, gold, CANDF), grp=grp)
    jobs.sort(key=lambda j: -len(j[2])); log("fitting", len(jobs), "experts")
    pool = cpu_layout.pool(PROCS, JOBS, ignore_sigint)
    try:
        for F, n, got in pool.imap_unordered(fit_job, jobs):
            log("fit", F, n, *got)
        pool.close(); pool.join()
    finally:
        pool.terminate()
    state = {"vec": vec, "tr_all": tr_all, "pool_gold": [gold[c] for c in tr_all], "pprod": dict(pprod), "fam_stats": FS,
             "top_src": {s: i for i, (s, _) in enumerate(srcs.most_common(60))}, "top_cwe": {s: i for i, (s, _) in enumerate(cwes.most_common(60))},
             "drift": drift, "experts": EXPERTS, "kernel_tables": KT, "lines": LINE, "family_lines": FLINE, "names": names,
             "spec_cols": [snames[i] for i in spec_cols], "rec_year": REC_YEAR,
             "inputs": {p: sha256_file(p) for p in (LAB, META, CNA, SPLIT, CDRIFT, CSPEC, L1, TH, KC)}, "sections": SECT,
             "script_sha256": sha256_file(os.path.abspath(__file__)), "fitted_utc": dt.datetime.utcnow().isoformat() + "Z"}
    sps.save_npz(os.path.join(OUT, "pool_tfidf.npz"), Xp.tocsr())
    with open(os.path.join(OUT, "state.pkl"), "wb") as f:
        pickle.dump(state, f, protocol=4)
    with open(os.path.join(OUT, "fit.json"), "w") as f:
        json.dump({k: state[k] for k in ("experts", "lines", "family_lines", "inputs", "script_sha256", "fitted_utc", "rec_year")}, f, indent=1)
    log("saved", OUT)


def main(argv):
    cmd, a = (argv[0], argv[1:]) if argv else (None, [])
    if cmd == "fit" and len(a) == 13:
        return fit(a)
    wmode = "calendar"
    if "--window" in a:
        i = a.index("--window"); wmode = a[i + 1] if i + 1 < len(a) else None; a = a[:i] + a[i + 2:]
    global NB_OUT
    if "--nb-out" in a:
        i = a.index("--nb-out"); NB_OUT = a[i + 1] if i + 1 < len(a) else None; a = a[:i] + a[i + 2:]
    if cmd == "score" and len(a) == 8 and wmode in ("calendar", "recent"):
        return score(a + [wmode])
    raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
