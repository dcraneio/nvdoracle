"""Shared definitions of the gold reranker (one package).

The CVSS v3.1 base metrics and their values, the candidate and window settings, the source-family router and the expert training
pools, the LightGBM settings, the out-of-fold 95% line, the CVE folds, and the readers for the labels, metadata and CNA files.
Every module of the chain (chain.sh) and of the scoring path (score.sh) takes these from here."""
import collections, datetime as dt, gzip, hashlib, json, multiprocessing as mp, os, signal, time

import numpy as np

M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
VALUES = {"AV": ["N", "A", "L", "P"], "AC": ["L", "H"], "PR": ["N", "L", "H"], "UI": ["N", "R"], "S": ["U", "C"],
          "C": ["H", "L", "N"], "I": ["H", "L", "N"], "A": ["H", "L", "N"]}
CODE = {m: {x: j for j, x in enumerate(VALUES[m])} for m in M}           # value -> index within its metric
SLOT = {(m, v): k for k, (m, v) in enumerate((m, v) for m in M for v in VALUES[m])}  # (metric, value) -> one-hot slot
NS = len(SLOT)

SEED = 20261002
PMIN, KMAX, NN, MIN_N = 0.05, 32, 10, 10       # candidate values (p >= PMIN or the argmax), top KMAX vectors, NN neighbours, family min n
LAG, WIN, ACC_WIN, DMIN_N = 7.0, 180.0, 365.0, 5  # drift windows: days before scoring, window days, CNA-acceptance days, min n
ERAS = [("<=2019", None, "2019"), ("2020-2022", "2020", "2022"), ("2023+", "2023", None)]

KERNEL = "416baaa9-dc9f-4396-8d5f-8c081fb06d67"
FAMILY = {KERNEL: "kernel", "cna@vuldb.com": "vuldb", "security-advisories@github.com": "github",
          "security@wordfence.com": "wordpress", "contact@wpscan.com": "wordpress", "audit@patchstack.com": "wordpress", "cve@mitre.org": "mitre"}
BASE_EXPERTS = ["kernel", "vuldb", "github", "wordpress", "mitre"]

T0 = time.time()


def elapsed():
    """whole seconds since this process imported the package"""
    return round(time.time() - T0)


def log(*a):
    print(elapsed(), "s", *a, flush=True)


def vd(s):
    """vector string -> tuple of values in M order"""
    return tuple(p.split(":")[1] for p in s.split("/") if ":" in p and p.split(":")[0] in M)


def vs(t):
    return "/".join("%s:%s" % (m, v) for m, v in zip(M, t)) if t else None


def ts(s):
    """ISO time -> hours since the epoch"""
    return dt.datetime.fromisoformat(s[:19]).timestamp() / 3600.0


def era_of(y):
    return next(n for n, lo, hi in ERAS if (lo is None or y >= lo) and (hi is None or y <= hi))


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def ignore_sigint():
    """pool initializer: Ctrl+C reaches the parent only, which tears the pool down"""
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def fork_pool(n):
    """fork pool whose workers ignore Ctrl+C (callers terminate it in a finally block)"""
    return mp.get_context("fork").Pool(n, initializer=ignore_sigint)


def jsonl(path):
    with gzip.open(path, "rt") as f:
        for line in f:
            yield json.loads(line)


def jsonl_want(path, want):
    """the rows of a jsonl.gz whose id is in want. A line that starts {"id": "<id>" with an id not in want is skipped without
    being parsed; every other line is parsed and checked, so the rows returned are exactly jsonl's rows with id in want."""
    pre = b'{"id": "'; n = len(pre); wb = {c.encode() for c in want}
    with gzip.open(path, "rb") as f:
        for line in f:
            if line.startswith(pre):
                j = line.find(b'"', n)
                if j > 0 and b"\\" not in line[n:j] and line[n:j] not in wb:
                    continue
            r = json.loads(line)
            if r["id"] in want:
                yield r


def by_id(path):
    return {r["id"]: r for r in jsonl(path)}


def lgb_params(n_jobs, seed=SEED):
    """the reranker's LightGBM settings (deterministic and force_col_wise)"""
    return dict(n_estimators=800, learning_rate=0.03, num_leaves=127, min_child_samples=100, colsample_bytree=0.8, subsample=0.7,
                subsample_freq=1, reg_lambda=1.0, random_state=seed, verbose=-1, n_jobs=n_jobs, deterministic=True, force_col_wise=True)


def cve_folds(n):
    """the reranker's CVE folds: KFold(5, shuffle, SEED) over the stacked CVE order"""
    from sklearn.model_selection import KFold
    fold = np.zeros(n, int)
    for f, (_, b) in enumerate(KFold(5, shuffle=True, random_state=SEED).split(np.arange(n))):
        fold[b] = f
    return fold


def route(ids, src, min_fam):
    """family per CVE: the fixed families by assigner, then 'a:<assigner>' for every other assigner with >= min_fam CVEs, else
    'residual'; returns (family array, expert list in fitting order)"""
    fam = np.array([FAMILY.get(src.get(c, ""), "other") for c in ids], dtype=object)
    cnt = collections.Counter(src.get(c, "") for i, c in enumerate(ids) if fam[i] == "other")
    for i, c in enumerate(ids):
        if fam[i] == "other":
            fam[i] = ("a:" + src.get(c, "")) if cnt[src.get(c, "")] >= min_fam else "residual"
    return fam, experts_of(fam)


def experts_of(families):
    return BASE_EXPERTS + sorted(k for k in set(families) if k.startswith("a:")) + ["residual"]


def training_pools(fam, experts):
    """per expert, the CVEs it trains on: its own family plus an equal-size seeded sample of the others (all of them if fewer)"""
    rng = np.random.default_rng(SEED); pools = {}
    for F in experts:
        own = np.flatnonzero(fam == F); oth = np.flatnonzero(fam != F)
        smp = rng.choice(oth, size=min(len(own), len(oth)), replace=False)
        pools[F] = np.zeros(len(fam), bool); pools[F][own] = True; pools[F][smp] = True
    return pools


def expert_table(path, drop_file=None):
    """a chain table for the expert fits: ids (train then val), ntr, X (float32, contiguous), y (int), grp (row -> CVE), starts (CVE row
    offsets + total), names; drop_file: JSON list of columns removed before fitting"""
    d = np.load(path, allow_pickle=True); names = list(d["names"])
    ntr = len(d["train_ids"]); ids = [str(x) for x in d["train_ids"]] + [str(x) for x in d["val_ids"]]
    X = np.vstack([d["Xtrain"], d["Xval"]]); y = np.concatenate([d["ytrain"], d["yval"]]).astype(int)
    drop = []
    if drop_file:
        with open(drop_file) as f:
            drop = json.load(f)
        if not all(c in names for c in drop):
            raise SystemExit(f"{drop_file}: columns missing from the table")
        keep = [k for k, n in enumerate(names) if n not in set(drop)]; X = np.ascontiguousarray(X[:, keep]); names = [names[k] for k in keep]
    if names[-2:] != ["cat_src", "cat_cwe"]:
        raise SystemExit(f"{path}: the last two columns are not the categorical pair")
    grp = np.concatenate([d["gtrain"].astype(np.int64), d["gval"].astype(np.int64) + ntr])
    starts = np.r_[0, np.flatnonzero(np.diff(grp)) + 1, len(grp)]
    if not np.all(grp[starts[:-1]] == np.arange(len(ids))):
        raise SystemExit(f"{path}: rows are not grouped one block per CVE")
    return {"ids": ids, "ntr": ntr, "X": X, "y": y, "grp": grp, "starts": starts, "names": names, "drop": drop}


def assigners(meta_path):
    """{id: assigner} over the whole metadata file"""
    return {r["id"]: r.get("source") or "" for r in jsonl(meta_path)}


def pick_rows(te_rows, grp, starts, y, pr, pb):
    """per CVE among the scored rows te_rows (grouped by CVE): (cve index, picked row's label == 1, its binary probability, picked row
    offset within the CVE's candidates, runner-up offset or None) -- pick = ranker argmax, runner-up = second in a stable sort"""
    rows_c = grp[te_rows]; u, st = np.unique(rows_c, return_index=True); en = np.r_[st[1:], len(rows_c)]
    for c_, a_, b_ in zip(u, st, en):
        j = a_ + int(np.argmax(pr[a_:b_])); runner = None
        if b_ - a_ > 1:
            o = np.argsort(-pr[a_:b_], kind="stable"); runner = te_rows[a_ + int(o[1])] - starts[c_]
        yield c_, y[te_rows[j]] == 1, pb[j], te_rows[j] - starts[c_], runner


def rank_labels(y, grp, ids, gold, cands_path):
    """the lambdarank picker's training label per candidate row. RR_RANK_LABEL=matches (the default; graded picker label, adopted by
    2026-10-25): the number of metrics where the candidate equals NVD's vector, 0-8; RR_RANK_LABEL=exact: y (1 for the
    exact vector). The binary confidence model always trains on y. cands_path: the table's candidates.npy (rows aligned with y);
    gold: {id: NVD vector tuple}."""
    mode = os.environ.get("RR_RANK_LABEL", "matches")
    if mode == "exact":
        return y
    if mode != "matches":
        raise SystemExit(f"RR_RANK_LABEL={mode}: expected matches or exact")
    C = np.load(cands_path)
    if C.shape != (len(y), 8):
        raise SystemExit(f"{cands_path}: {C.shape} candidate rows for {len(y)} table rows")
    G = np.array([[CODE[m][v] for m, v in zip(M, gold[c])] for c in ids], np.int64)
    yr = (C.astype(np.int64) == G[grp]).sum(1)
    if not np.array_equal(yr == 8, y == 1):
        raise SystemExit("graded label disagrees with the exact label")
    log("graded picker label: rows by matches", np.bincount(yr, minlength=9).tolist())
    return yr


def line95(raw, ok):
    """the confidence of the last CVE in the largest top-confidence prefix with accuracy >= 0.95 (inf if none)"""
    o = np.argsort(-raw, kind="stable"); acc = np.cumsum(ok[o]) / np.arange(1, len(o) + 1); w = np.where(acc >= 0.95)[0]
    return raw[o][w[-1]] if len(w) else np.inf


def other_fold_answer(raw, ok, folds, scope):
    """answered flags: for each fold f, the 95% line of the other folds' CVEs within scope, applied to f's CVEs within scope"""
    ans = np.zeros(len(raw), bool)
    for f in range(5):
        tr = scope & (folds != f); te = scope & (folds == f)
        if not tr.any() or not te.any():
            continue
        ans[te] = raw[te] >= line95(raw[tr], ok[tr])
    return ans


def read_labels(path, want=None):
    """(lab {id: (description, NVD vector tuple or None)}, era {id: str}, published {id: str})"""
    lab, era, pub = {}, {}, {}
    for r in (jsonl(path) if want is None else jsonl_want(path, want)):
        if want is None or r["id"] in want:
            lab[r["id"]] = (r["desc"], vd(r["vector"]) if r.get("vector") else None); era[r["id"]] = str(r.get("era"))
            pub[r["id"]] = str(r.get("published") or "")
    return lab, era, pub


def read_meta(path, want):
    """{id: (assigner, first CNA CWE or 'none')}"""
    meta = {}
    for r in jsonl_want(path, want):
        if r["id"] in want:
            meta[r["id"]] = (r.get("source") or "", (r.get("cwe_cna") or ["none"])[0] if r.get("cwe_cna") else "none")
    return meta


def read_cna(path, want):
    """(CNA vector as of NVD's first scoring {id: tuple}, NVD first-scoring time {id: hours})"""
    cna, tsc = {}, {}
    for r in jsonl_want(path, want):
        if r["id"] in want:
            if r.get("cna_asof"):
                cna[r["id"]] = vd("X/" + r["cna_asof"]["vector"])
            if r.get("nvd_first_31"):
                tsc[r["id"]] = ts(r["nvd_first_31"])
    return cna, tsc
