"""Time-relative NVD-practice columns for the gold reranker table (2026-10-09, speed work 2026-10-24).

Each CVE's columns come only from OTHER labeled CVEs that NVD scored in a window ending LAG days before this CVE's own NVD scoring
time (cna_asof 'nvd_first_31'), so same-sitting siblings cannot leak in. New columns (inserted before the two categorical columns):
  win_<fam>_logn, win_<fam>_share_<m>   fam = assigner, assigner_cwe; window WIN days; share of the window's CVEs whose NVD value for
                                        metric m equals the candidate's (NaN under DMIN_N CVEs)
  acc_logn, acc_rate_<m>                the assigner's rate of NVD keeping the CNA's value for metric m, among window CVEs with a CNA
                                        vector (window ACC_WIN days; NaN under DMIN_N)
  acc_support_<m>                       acc_rate_m if the candidate's value equals the CNA's, 1 - acc_rate_m if not (NaN without a CNA
                                        vector or rate)
  pub_year                              CVE publication year
Candidates come from the table's candidates.npy; every row's label must equal candidate == NVD vector (the run stops otherwise).
Writes OUT_NPZ (uncompressed) and OUT_NPZ with .json.
Usage: python analysis/reranker/gold/drift.py OUT_NPZ BASE_NPZ CANDIDATES_NPY LABELS META CNA_ASOF"""
import collections, hashlib, json, math, os, sys

import numpy as np

from analysis.reranker.gold.common import ACC_WIN, CODE, DMIN_N, LAG, M, NS, SLOT, VALUES, WIN, read_cna, read_labels, read_meta

FAMS = ["assigner", "assigner_cwe"]
NEW_NAMES = ([f"win_{f}_logn" for f in FAMS] + [f"win_{f}_share_{m}" for f in FAMS for m in M]
             + ["acc_logn"] + [f"acc_rate_{m}" for m in M] + [f"acc_support_{m}" for m in M] + ["pub_year"])


def by_time(t, ix):
    """the CVE indices ix of one key, in scoring-time order (stable)"""
    ix = np.array(ix)
    return ix[np.argsort(t[ix], kind="stable")]


def window_sums(tk, vals, width):
    """tk: scoring times in order, vals: their rows (float32) in the same order -> per CVE, the number of CVEs and the summed rows in
    [t - (width + LAG) days, t - LAG days)"""
    cum = np.vstack([np.zeros((1, vals.shape[1]), np.float32), np.cumsum(vals, 0)])
    lo = np.searchsorted(tk, tk - (width + LAG) * 24, side="left"); hi = np.searchsorted(tk, tk - LAG * 24, side="left")
    return hi - lo, cum[hi] - cum[lo]


def main(argv):
    OUT, BASE, CANDF, LAB, META, CNA = argv
    d = np.load(BASE, allow_pickle=True); names = list(d["names"])
    if names[-2:] != ["cat_src", "cat_cwe"]:
        raise SystemExit(f"{BASE}: the last two columns are not the categorical pair")
    ids = [str(x) for x in d["train_ids"]] + [str(x) for x in d["val_ids"]]; N = len(ids); ntr = len(d["train_ids"])
    y = np.concatenate([d["ytrain"], d["yval"]]).astype(int); grp = np.concatenate([d["gtrain"].astype(np.int64), d["gval"].astype(np.int64) + ntr])
    starts = np.r_[0, np.flatnonzero(np.diff(grp)) + 1, len(grp)]
    CAND = np.load(CANDF)
    if not np.all(grp[starts[:-1]] == np.arange(N)) or CAND.shape != (len(y), 8):
        raise SystemExit("table rows and candidates do not line up")
    idset = set(ids); lab, _, pub_s = read_labels(LAB, idset); meta = read_meta(META, idset); cna, tsc = read_cna(CNA, idset)
    gold = {c: lab[c][1] for c in lab}; pub = {c: int(pub_s[c][:4] or 0) for c in lab}
    print("loaded", N, "cves; scoring times", len(tsc), "cna vectors", len(cna), flush=True)
    # every row's label must be candidate == NVD vector
    rc = np.repeat(np.arange(N), np.diff(starts))
    GC = np.array([[CODE[m][x] for m, x in zip(M, gold[c])] for c in ids], np.int8)
    bad = int(len(np.unique(rc[(CAND == GC[rc]).all(1).astype(int) != y])))
    print("candidate rebuild mismatching cves:", bad, flush=True)
    if bad:
        raise SystemExit("rebuild does not match the base table")
    t = np.array([tsc.get(c, np.nan) for c in ids])
    if np.isnan(t).any():
        raise SystemExit("CVEs without an NVD scoring time")
    onehot = np.zeros((N, NS), np.float32)
    for i, c in enumerate(ids):
        for m, v in zip(M, gold[c]):
            onehot[i, SLOT[(m, v)]] = 1
    keyf = {"assigner": lambda c: meta.get(c, ("", ""))[0], "assigner_cwe": lambda c: "|".join(meta.get(c, ("", "none")))}
    win_n = {f: np.zeros(N) for f in FAMS}; win_cnt = {f: np.zeros((N, NS), np.float32) for f in FAMS}
    for f in FAMS:
        by = collections.defaultdict(list)
        for i, c in enumerate(ids):
            by[keyf[f](c)].append(i)
        for ix in by.values():
            o = by_time(t, ix); win_n[f][o], win_cnt[f][o] = window_sums(t[o], onehot[o], WIN)
    acc_n = np.zeros(N); acc_k = np.zeros((N, 8))
    by = collections.defaultdict(list)
    for i, c in enumerate(ids):
        if c in cna:
            by[keyf["assigner"](c)].append(i)
    for ix in by.values():  # share of the assigner's CNA-vector CVEs in the window whose NVD value kept the CNA's
        o = by_time(t, ix)
        agree = np.array([[cna[ids[i]][j] == gold[ids[i]][j] for j in range(8)] for i in o], np.float32)
        acc_n[o], acc_k[o] = window_sums(t[o], agree, ACC_WIN)
    # the new columns over all candidate rows (rc: row -> CVE); float64 arithmetic, float32 storage
    Z = np.full((len(y), len(NEW_NAMES)), np.nan, np.float32)
    has = np.array([c in cna for c in ids])
    for j, f in enumerate(FAMS):
        Z[:, j] = np.array([math.log1p(win_n[f][i]) for i in range(N)])[rc]
    SLOTC = np.array([[SLOT[(m, x)] for x in VALUES[m]] + [-1] * (4 - len(VALUES[m])) for m in M])  # metric, value code -> slot
    with np.errstate(divide="ignore", invalid="ignore"):
        for fi, f in enumerate(FAMS):
            n = win_n[f][rc]
            for mi in range(8):
                v = win_cnt[f][rc, SLOTC[mi][CAND[:, mi]]].astype(np.float64) / n
                Z[:, 2 + fi * 8 + mi] = np.where(n >= DMIN_N, v, np.nan)
        Z[:, 18] = np.where(has, np.array([math.log1p(acc_n[i]) for i in range(N)]), np.nan)[rc]
        rate = np.where(has[:, None] & (acc_n[:, None] >= DMIN_N), acc_k / np.maximum(acc_n, 1)[:, None], np.nan)  # per CVE, 8 metrics
        R = rate[rc]; Z[:, 19:27] = R
        CC = np.array([[CODE[m].get(x, -1) for m, x in zip(M, cna[c])] if c in cna else [-1] * 8 for c in ids], np.int8)[rc]
        Z[:, 27:35] = np.where(has[rc][:, None] & ~np.isnan(R), np.where(CAND == CC, R, 1 - R), np.nan)
    Z[:, 35] = np.array([float(pub[c]) for c in ids])[rc]
    Xall = np.vstack([d["Xtrain"], d["Xval"]]); Xn = np.hstack([Xall[:, :-2], Z, Xall[:, -2:]]); nn = names[:-2] + NEW_NAMES + names[-2:]
    np.savez(OUT, Xtrain=Xn[:len(d["ytrain"])], ytrain=d["ytrain"], gtrain=d["gtrain"], Xval=Xn[len(d["ytrain"]):], yval=d["yval"],
             gval=d["gval"], names=np.array(nn), train_ids=d["train_ids"], val_ids=d["val_ids"], val_fold=d["val_fold"])
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    info = {"script_sha256": own, "base": BASE, "out": OUT, "cves": N, "rows": int(len(y)),
            "columns": len(nn), "new_columns": NEW_NAMES, "params": {"lag_days": LAG, "window_days": WIN, "acc_window_days": ACC_WIN, "min_n": DMIN_N},
            "rebuild_mismatch_cves": bad, "cves_with_cna": sum(c in cna for c in ids),
            "nan_share_new_columns": {n_: round(float(np.isnan(Z[:, j]).mean()), 4) for j, n_ in enumerate(NEW_NAMES)}}
    with open(OUT.replace(".npz", ".json"), "w") as f:
        json.dump(info, f, indent=1)
    print(json.dumps({k: info[k] for k in ("cves", "rows", "columns", "rebuild_mismatch_cves", "cves_with_cna")}), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
