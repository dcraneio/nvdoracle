#!/usr/bin/env python3
"""Apply the locked (gold-fit) reranker to a scored set of CVEs: fit every family expert on ALL five folds of the gold table, score
the table's val rows (the 2026 test set), and apply the family x era 95% lines set on the five folds' out-of-fold scores.
2026-10-15. CPU; read-only on inputs. One pass; the scored set's labels are used only to report accuracy.

Recipe, identical to the chain that set the lines (rerank_experts2_fast.py / rerank_experts_spec.py, deterministic LightGBM):
  families   from the chain's level-1 per-CVE file for train CVEs; a scored CVE joins the family of its assigner when that family
             has an expert, else 'residual'
  training   per family: its own train CVEs plus an equal-size seeded random sample of other train CVEs (same seed, same expert
             order, same N as the chain, so the pools are the chain's pools), all five folds
  picker     LightGBM lambdarank over the candidate rows; confidence = LightGBM binary probability of the picked row
  kernel     the kernel expert is fit on the spec table (bug-class columns) and overrides the level-1 kernel result; spec columns for
             scored kernel CVEs come from the class tables over all train kernel CVEs
  lines      per family x era over all five folds' out-of-fold scores (largest top-confidence prefix with accuracy >= 0.95); a
             segment with fewer than MIN_CELL CVEs uses its family's line (variant FE); a scored CVE's era is its publication year's
Checks: the train rows of the apply table must equal the chain's drift table column for column (NaN-aware), and the spec table's base
columns likewise; the script stops otherwise.
Usage: PYTHONPATH=... RR_JOBS=8 RR_PROCS=3 rerank_gold_apply.py OUTDIR APPLY_DRIFT_NPZ CHAIN_DRIFT_NPZ CHAIN_SPEC_NPZ L1_CVES THRESH_CVES \
       META LABELS KERNEL_CLASSES_CVES TEST_PREDS TAG [MIN_CELL]
Writes OUTDIR/apply_<tag>.json and OUTDIR/apply_<tag>_cves.jsonl.gz."""
import collections, gzip, hashlib, json, math, multiprocessing as mp, os, signal, sys, time
import numpy as np

OUTD, FEAT, CFEAT, CSPEC, L1, TH, META, LAB, KC, TESTP, TAG = sys.argv[1:12]
MIN_CELL = int(sys.argv[12]) if len(sys.argv) > 12 else 1000
SEED = 20261002; MIN_FAM = 1000; MIN_N = 10
JOBS = int(os.environ.get("RR_JOBS", "8")); PROCS = int(os.environ.get("RR_PROCS", "3"))
FAMILY = {"416baaa9-dc9f-4396-8d5f-8c081fb06d67": "kernel", "cna@vuldb.com": "vuldb", "security-advisories@github.com": "github",
          "security@wordfence.com": "wordpress", "contact@wpscan.com": "wordpress", "audit@patchstack.com": "wordpress", "cve@mitre.org": "mitre"}
BASE_EXPERTS = ["kernel", "vuldb", "github", "wordpress", "mitre"]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
VALUES = {"AV": ["N", "A", "L", "P"], "AC": ["L", "H"], "PR": ["N", "L", "H"], "UI": ["N", "R"], "S": ["U", "C"], "C": ["H", "L", "N"], "I": ["H", "L", "N"], "A": ["H", "L", "N"]}
ERAS = [("<=2019", None, "2019"), ("2020-2022", "2020", "2022"), ("2023+", "2023", None)]
FINAL = dict(n_estimators=800, learning_rate=0.03, num_leaves=127, min_child_samples=100, colsample_bytree=0.8, subsample=0.7,
             subsample_freq=1, reg_lambda=1.0, random_state=SEED, verbose=-1, n_jobs=JOBS, deterministic=True, force_col_wise=True)
t0 = time.time()


def log(*a): print(round(time.time() - t0), "s", *a, flush=True)
def vd(s): return tuple(p.split(":")[1] for p in s.split("/") if ":" in p and p.split(":")[0] in M)
def era_of(y): return next(n for n, lo, hi in ERAS if (lo is None or y >= lo) and (hi is None or y <= hi))
def same(a, b): return a.shape == b.shape and np.array_equal(np.isnan(a), np.isnan(b)) and np.allclose(np.nan_to_num(a), np.nan_to_num(b), rtol=0, atol=0)


# ---------- tables
d = np.load(FEAT, allow_pickle=True); names = list(d["names"]); assert names[-2:] == ["cat_src", "cat_cwe"]
tr_ids = [str(x) for x in d["train_ids"]]; va_ids = [str(x) for x in d["val_ids"]]; ids = tr_ids + va_ids; ntr, N = len(tr_ids), len(ids)
X = np.vstack([d["Xtrain"], d["Xval"]]); y = np.concatenate([d["ytrain"], d["yval"]]).astype(int)
grp = np.concatenate([d["gtrain"].astype(np.int64), d["gval"].astype(np.int64) + ntr])
starts = np.r_[0, np.flatnonzero(np.diff(grp)) + 1, len(grp)]; assert np.all(grp[starts[:-1]] == np.arange(N))
CAT = [X.shape[1] - 2, X.shape[1] - 1]
cd = np.load(CFEAT, allow_pickle=True)
assert [str(x) for x in cd["train_ids"]] == tr_ids and list(cd["names"]) == names, "train ids / columns differ from the chain's drift table"
assert same(cd["Xtrain"], d["Xtrain"]) and np.array_equal(cd["ytrain"], d["ytrain"]), "train rows differ from the chain's drift table"
cs = np.load(CSPEC, allow_pickle=True); snames = list(cs["names"]); spec_cols = [i for i, n in enumerate(snames) if n.startswith("spec")]
base_cols = [i for i, n in enumerate(snames) if not n.startswith("spec")]
assert [snames[i] for i in base_cols] == names and [str(x) for x in cs["train_ids"]] == tr_ids
assert same(cs["Xtrain"][:, base_cols], d["Xtrain"]), "spec table base columns differ from the drift table"
log("tables: train cves", ntr, "scored cves", len(va_ids), "columns", X.shape[1], "spec columns", len(spec_cols))

# ---------- families (train from the chain; scored by assigner)
l1 = {}
for l in gzip.open(L1, "rt"):
    r = json.loads(l); l1[r["id"]] = r
src = {}
for l in gzip.open(META, "rt"):
    r = json.loads(l); src[r["id"]] = r.get("source") or ""
fam = np.array([l1[c]["family"] for c in tr_ids] + ["?"] * len(va_ids), dtype=object)
EXPERTS = BASE_EXPERTS + sorted(k for k in set(fam[:ntr]) if k.startswith("a:")) + ["residual"]
have = set(EXPERTS)
for i, c in enumerate(va_ids):
    F = FAMILY.get(src.get(c, ""), None) or ("a:" + src.get(c, ""))
    fam[ntr + i] = F if F in have else "residual"
# the chain's family pools: same rng, same expert order, same N (train only)
rng = np.random.default_rng(SEED); TRAIN_CVES = {}
ftr = fam[:ntr]
for F in EXPERTS:
    own = np.flatnonzero(ftr == F); oth = np.flatnonzero(ftr != F)
    smp = rng.choice(oth, size=min(len(own), len(oth)), replace=False)
    m = np.zeros(N, bool); m[own] = True; m[smp] = True; TRAIN_CVES[F] = m
log("families (scored)", dict(collections.Counter(fam[ntr:])))

# ---------- labels, eras, encoder-only picks
gold, pub = {}, {}
idset = set(ids)
for l in gzip.open(LAB, "rt"):
    r = json.loads(l)
    if r["id"] in idset: gold[r["id"]] = vd(r["vector"]); pub[r["id"]] = str(r.get("published") or "")[:7]
enc = {}
for l in gzip.open(TESTP, "rt"):
    r = json.loads(l)
    if r["id"] in idset: enc[r["id"]] = (r["pred"] == r["gold"], r["gold"])
assert all(c in enc for c in va_ids), "scored CVEs missing from the prediction file"

# ---------- kernel spec columns for the scored kernel CVEs (class tables over all train kernel CVEs)
kcls = {}
for l in gzip.open(KC, "rt"):
    r = json.loads(l); kcls[r["id"]] = r["class"]
SLOT = {}; s_ = 0
for m in M:
    for v in VALUES[m]: SLOT[(m, v)] = s_; s_ += 1
cnt = collections.defaultdict(lambda: np.zeros(s_)); ex = collections.defaultdict(collections.Counter); nn = collections.Counter()
for i, c in enumerate(tr_ids):
    if fam[i] != "kernel": continue
    k = kcls.get(c, "none"); nn[k] += 1; ex[k][gold[c]] += 1
    for m, v in zip(M, gold[c]): cnt[k][SLOT[(m, v)]] += 1
Xs = np.full((len(y), len(spec_cols)), np.nan, np.float32); Xs[:len(d["ytrain"])] = cs["Xtrain"][:, spec_cols]
spec1 = [i for i, j in enumerate(spec_cols) if snames[j].startswith("spec1")]; assert len(spec1) == 10
Xspec = None  # built in main() once the scored kernel rows' spec columns are filled
log("kernel scored cves", int(sum(1 for i in range(len(va_ids)) if fam[ntr + i] == "kernel")))


def _init(): signal.signal(signal.SIGINT, signal.SIG_IGN)


def fit_job(F):
    import lightgbm as lgb
    XX = Xspec if F == "kernel_spec" else X; FF = "kernel" if F == "kernel_spec" else F; cat = [XX.shape[1] - 2, XX.shape[1] - 1]
    tr = TRAIN_CVES[FF][grp] & (grp < ntr); te = (fam[grp] == FF) & (grp >= ntr)
    if not te.any(): return F, np.zeros(0, int), np.zeros(0), np.zeros(0)
    mb = lgb.LGBMClassifier(**FINAL); mb.fit(XX[tr], y[tr], categorical_feature=cat)
    _, cnt_ = np.unique(grp[tr], return_counts=True)
    mr = lgb.LGBMRanker(objective="lambdarank", **FINAL); mr.fit(XX[tr], y[tr], group=cnt_, categorical_feature=cat)
    return F, np.flatnonzero(te), mb.predict_proba(XX[te])[:, 1], mr.predict(XX[te])


def main():
    global Xspec
    # fill the spec share columns for scored kernel rows: candidate values come from rebuilding the candidate list exactly as the
    # table did (same PMIN / KMAX / ordering) from the prediction file's metric probabilities
    import itertools
    probs = {}
    for l in gzip.open(TESTP, "rt"):
        r = json.loads(l)
        if r["id"] in idset: probs[r["id"]] = r["metric_probs"]
    bad = 0
    for i, c in enumerate(va_ids):
        if fam[ntr + i] != "kernel": continue
        k = kcls.get(c, "none"); n = nn[k]; a, b = starts[ntr + i], starts[ntr + i + 1]
        Xs[a:b, spec1[0]] = math.log1p(n)
        if n < MIN_N: continue
        opts = []
        for m in M:
            p = probs[c][m]; am = int(np.argmax(p)); opts.append([(VALUES[m][j], float(p[j])) for j in range(len(p)) if p[j] >= 0.05 or j == am])
        allc = sorted(((sum(math.log(max(x[1], 1e-12)) for x in cb), tuple(x[0] for x in cb)) for cb in itertools.product(*opts)), key=lambda t: -t[0])
        cands = [v for _, v in allc[:32]]
        if len(cands) != b - a or any(int(v == gold[c]) != y[a + j] for j, v in enumerate(cands)): bad += 1; continue
        for j, v in enumerate(cands):
            Xs[a + j, spec1[1:9]] = [cnt[k][SLOT[(m, x)]] / n for m, x in zip(M, v)]; Xs[a + j, spec1[9]] = ex[k][v] / n
    if bad: raise SystemExit("candidate rebuild mismatch on %d scored kernel cves" % bad)
    Xspec = np.hstack([X[:, :-2], Xs, X[:, -2:]])
    # ---------- lines from the chain's five-fold out-of-fold scores
    th = [json.loads(l) for l in gzip.open(TH, "rt")]
    seg = collections.defaultdict(list); famall = collections.defaultdict(list)
    for r in th: seg[(r["family"], r["era"])].append((r["raw"], r["ok"])); famall[r["family"]].append((r["raw"], r["ok"]))
    def line(pairs):
        raw = np.array([p[0] for p in pairs]); ok = np.array([p[1] for p in pairs]); o = np.argsort(-raw, kind="stable")
        acc = np.cumsum(ok[o]) / np.arange(1, len(o) + 1); w = np.where(acc >= 0.95)[0]
        return float(raw[o][w[-1]]) if len(w) else float("inf")
    LINE = {}
    for (F, E), pairs in seg.items():
        LINE[(F, E)] = (line(pairs), "segment", len(pairs)) if len(pairs) >= MIN_CELL else (line(famall[F]), "family", len(pairs))
    FLINE = {F: line(p) for F, p in famall.items()}
    # ---------- fits: every family on all five folds, kernel also on the spec table
    jobs = sorted(EXPERTS + ["kernel_spec"], key=lambda F: -int(TRAIN_CVES["kernel" if F == "kernel_spec" else F].sum()))
    pick_ok = np.zeros(N, bool); raw = np.full(N, np.nan); l1_ok = np.zeros(N, bool); l1_raw = np.full(N, np.nan)
    pool = mp.get_context("fork").Pool(PROCS, initializer=_init)
    try:
        for F, te_rows, pb, pr in pool.imap_unordered(fit_job, jobs):
            if len(te_rows):
                rows_c = grp[te_rows]; u, st = np.unique(rows_c, return_index=True); en = np.r_[st[1:], len(rows_c)]
                for c_, a_, b_ in zip(u, st, en):
                    j = a_ + int(np.argmax(pr[a_:b_])); o_, r_ = y[te_rows[j]] == 1, pb[j]
                    if F == "kernel_spec": pick_ok[c_] = o_; raw[c_] = r_
                    else:
                        l1_ok[c_] = o_; l1_raw[c_] = r_
                        if F != "kernel": pick_ok[c_] = o_; raw[c_] = r_
            log("done", F, len(te_rows))
        pool.close(); pool.join()
    finally:
        pool.terminate()
    # ---------- apply lines, report
    out = []; blocks = collections.defaultdict(lambda: collections.Counter())
    for i, c in enumerate(va_ids):
        g = ntr + i; F = fam[g]; E = era_of(pub[c][:4]); ln, how, nseg = LINE.get((F, E), (FLINE.get(F, float("inf")), "family(no segment)", 0))
        ans = bool(raw[g] >= ln); eo = bool(enc[c][0]); gin = bool(y[starts[g]:starts[g + 1]].max())
        out.append({"id": c, "family": F, "era": E, "published": pub[c], "encoder_correct": eo, "gold_in_candidates": gin,
                    "l1_ok": bool(l1_ok[g]), "l1_raw": float(l1_raw[g]), "ok": bool(pick_ok[g]), "raw": float(raw[g]), "line": ln, "line_from": how, "answered": ans})
        for key in ("all", "fam:" + F, "month:" + pub[c]):
            b = blocks[key]; b["cves"] += 1; b["encoder_exact"] += eo; b["gold_in_candidates"] += gin; b["pick_exact"] += pick_ok[g]
            b["answered"] += ans; b["answered_ok"] += ans and pick_ok[g]
    def fmt(b):
        n = b["cves"]; a = b["answered"]
        return {"cves": n, "encoder_exact": round(b["encoder_exact"] / n, 4), "gold_in_candidates": round(b["gold_in_candidates"] / n, 4),
                "pick_exact": round(b["pick_exact"] / n, 4), "answered": round(a / n, 4), "accuracy": round(b["answered_ok"] / a, 4) if a else None}
    used = {(r["family"], r["era"]) for r in out}  # segments that occur among the scored CVEs
    res = {"script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(), "inputs": [FEAT, CFEAT, CSPEC, L1, TH, META, LAB, KC, TESTP],
           "min_cell": MIN_CELL, "scored_cves": len(va_ids), "train_cves": ntr, "experts": EXPERTS,
           "lines_used": {F + "|" + E: {"line": v[0], "from": v[1], "segment_cves": v[2]} for (F, E), v in LINE.items() if (F, E) in used},
           "overall": fmt(blocks["all"]), "by_family": {k[4:]: fmt(v) for k, v in sorted(blocks.items()) if k.startswith("fam:")},
           "by_month": {k[6:]: fmt(v) for k, v in sorted(blocks.items()) if k.startswith("month:")}, "seconds": round(time.time() - t0)}
    os.makedirs(OUTD, exist_ok=True)
    json.dump(res, open(os.path.join(OUTD, "apply_%s.json" % TAG), "w"), indent=1)
    with gzip.open(os.path.join(OUTD, "apply_%s_cves.jsonl.gz" % TAG), "wt") as fo:
        for r in out: fo.write(json.dumps(r) + "\n")
    print(json.dumps({"overall": res["overall"], "by_month": res["by_month"]}, indent=1))
    for F, b in res["by_family"].items(): print("%-40s n=%6d enc %.4f pick %.4f ans %.4f acc %s" % (F, b["cves"], b["encoder_exact"], b["pick_exact"], b["answered"], b["accuracy"]))


if __name__ == "__main__":
    main()
