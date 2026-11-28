#!/usr/bin/env python3
"""Distribution-shift analysis of the gold system, 2025 (in-year, five-fold out-of-fold) vs 2026 (out-of-time, one pass).
2026-10-16. CPU; read-only on inputs; no model runs. Strata are fixed here before any number is computed:
  family      the gold reranker's expert family (from the per-CVE files)
  precedent   nearest training-corpus description (TF-IDF 1-3gram top-1; pool = eras before the CVE's own) has word-3gram Jaccard >= 0.5
  cna         a CNA vector existed at NVD scoring time
  window      2026 only: NVD first scoring before / on-or-after 2026-04-15 (NIST enrichment scope change)
Outputs (OUT_JSON):
  A strata        per stratum and pooled, both years: n, share, encoder exact, pick exact, answered, accuracy on answered, 95% bootstrap CIs
  B decomposition direct standardization: expected 2026 pick/answered under 2025 per-stratum rates with 2026 weights (family x precedent x cna;
                  missing cells fall back to family, then pooled); mix and within-stratum components with bootstrap CIs
  C domain        logistic domain classifier 2025 vs 2026 on covariates (family, precedent, cna, description length, sections, section chars);
                  5-fold AUC, coefficients
  D reweighted    importance-weighted 2025 (weights from the domain classifier, clipped at W_CLIP): expected 2026 under no concept drift
  E labels_only   per family x cna, both years: NVD within-year self-agreement on repeated text (Jaccard >= 0.5), CNA whole-vector and per-metric
                  keep rates, value-share drift (sum of absolute share changes per metric, 2025 -> 2026)
  F curves        risk-coverage curves on the raw confidence (global sweep, and per family), coverage at accuracy targets, AURC; both years
  G reliability   accuracy per raw-score decile, ECE, both years
  H changepoint   2026 by NVD scoring month: pick/answered/accuracy; best two-segment split of the monthly pick rate and a permutation p-value
Usage: PYTHONPATH=<repo root> python3 analysis/writeup/shift_analysis.py OUT_JSON LABELS META CNA_ASOF SPLIT_ERA SPLIT_GOLD THRESH_CVES APPLY_CVES ENC25_GLOB ENC26 SECTIONS KEV_JSON"""
import collections, glob, gzip, json, math, re, sys, time
import numpy as np
from analysis import textsim  # repo root on PYTHONPATH
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import roc_auc_score
OUT, LAB, META, CNA, SPLIT_ERA, SPLIT_GOLD, TH, AP, ENC25, ENC26, SECT, KEV = sys.argv[1:13]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
SEED, NBOOT, W_CLIP, TARGETS = 20261016, 1000, 20.0, [0.95, 0.925, 0.90, 0.875, 0.85]
rng = np.random.default_rng(SEED); t0 = time.time()
def log(*a): print(round(time.time() - t0), "s", *a, flush=True)
def vd(s): return tuple(p.split(":")[1] for p in s.split("/") if ":" in p and p.split(":")[0] in M)
def norm(s): return re.sub(r"\s+", " ", s.lower()).strip()
def sh(s):
    w = norm(s).split(); return set(zip(w, w[1:], w[2:])) if len(w) >= 3 else {tuple(w)}
_sh = {}
def shg(c):  # shingles per CVE, built once
    v = _sh.get(c)
    if v is None: v = _sh[c] = sh(desc[c])
    return v
def r4(x): return None if x is None or (isinstance(x, float) and math.isnan(x)) else round(float(x), 4)

# ---------- inputs
desc, gold, era = {}, {}, {}
for l in gzip.open(LAB, "rt"):
    r = json.loads(l); desc[r["id"]] = r["desc"]; gold[r["id"]] = vd(r["vector"]); era[r["id"]] = str(r.get("era"))
src = {}
for l in gzip.open(META, "rt"):
    r = json.loads(l); src[r["id"]] = r.get("source") or ""
cna, tsc = {}, {}
for l in gzip.open(CNA, "rt"):
    r = json.loads(l)
    if r.get("cna_asof"): cna[r["id"]] = vd("X/" + r["cna_asof"]["vector"])
    if r.get("nvd_first_31"): tsc[r["id"]] = str(r["nvd_first_31"])[:10]
kev = set(json.load(open(KEV)))
va25 = set(json.load(open(SPLIT_ERA))["ids"]["val"]); te26 = set(json.load(open(SPLIT_GOLD))["ids"]["test"])
rows = {}  # id -> dict(year, family, ok, raw, answered, enc)
for l in gzip.open(TH, "rt"):
    r = json.loads(l)
    if r["id"] in va25: rows[r["id"]] = {"year": "2025", "family": r["family"], "ok": bool(r["ok"]), "raw": float(r["raw"]), "ans": bool(r["answered"]["FE"])}
for l in gzip.open(AP, "rt"):
    r = json.loads(l); rows[r["id"]] = {"year": "2026", "family": r["family"], "ok": bool(r["ok"]), "raw": float(r["raw"]), "ans": bool(r["answered"]), "enc": bool(r["encoder_correct"])}
for f in glob.glob(ENC25):
    for l in gzip.open(f, "rt"):
        r = json.loads(l)
        if r["id"] in rows and rows[r["id"]]["year"] == "2025": rows[r["id"]]["enc"] = r["pred"] == r["gold"]
assert all("enc" in r for r in rows.values()), "encoder predictions missing for some CVEs"
nsec, schars = collections.Counter(), collections.Counter()
for l in gzip.open(SECT, "rt", encoding="utf-8"):
    if l.startswith('{"cve": "') and l[9:l.index('"', 9)] not in rows: continue
    r = json.loads(l)
    if r["cve"] in rows and r["stage"] != "cvelist": nsec[r["cve"]] += 1; schars[r["cve"]] += len(r["text"])
log("rows", collections.Counter(r["year"] for r in rows.values()))
# precedent flag: nearest prior-era training description
ids25 = sorted(c for c in rows if rows[c]["year"] == "2025"); ids26 = sorted(c for c in rows if rows[c]["year"] == "2026")
# All TF-IDF fits up front, side by side: the two precedent searches (pool = earlier eras) and E's within-year searches per family.
nd = {c: norm(desc[c]) for c in gold}
P3 = dict(ngram_range=(1, 3), sublinear_tf=True, min_df=2, max_features=600000, dtype=np.float32); P4 = dict(P3, max_features=400000)
fam_sizes = collections.Counter(rows[c]["family"] for c in ids26)
E_ids = {(F, y): [c for c in (ids25 if y == "2025" else ids26) if rows[c]["family"] == F] for F, _ in fam_sizes.most_common(12) for y in ("2025", "2026")}
E_fit = [k for k, v in E_ids.items() if len(v) >= 50]
pools = {"2025": sorted(c for c in gold if era[c] < "2025"), "2026": sorted(c for c in gold if era[c] < "2026")}
mats = textsim.tfidf_many([(P3, [nd[c] for c in pools[y]], [nd[c] for c in (ids25 if y == "2025" else ids26)]) for y in ("2025", "2026")]
                          + [(P4, [nd[c] for c in E_ids[k]], None) for k in E_fit], procs=12)
E_X = {k: X for k, (X, _) in zip(E_fit, mats[2:])}
def precedent(ids, pool, Xp, Xq):  # nearest earlier-era description, as the dense argmax
    out = {}
    for c, j in zip(ids, textsim.rows_argmax(Xq, Xp).tolist()):
        p = pool[j]; a, b = shg(c), shg(p); out[c] = len(a & b) / max(len(a | b), 1)
    return out
jac = precedent(ids25, pools["2025"], *mats[0]); jac.update(precedent(ids26, pools["2026"], *mats[1]))
for c, r in rows.items():
    r["prec"] = jac[c] >= 0.5; r["cna"] = c in cna; r["kev"] = c in kev; r["dlen"] = len(desc[c]); r["nsec"] = nsec[c]; r["schars"] = schars[c]
    r["window"] = (None if r["year"] == "2025" else ("pre" if tsc.get(c, "9999") < "2026-04-15" else "post")); r["month"] = tsc.get(c, "")[:7]
log("precedent flags done")
R25 = [rows[c] for c in ids25]; R26 = [rows[c] for c in ids26]

# ---------- A. strata
def rate(rs, key): return float(np.mean([r[key] for r in rs])) if rs else float("nan")
def acc_ans(rs):
    a = [r for r in rs if r["ans"]]; return float(np.mean([r["ok"] for r in a])) if a else float("nan")
def boot(v, n=NBOOT):  # percentile CI of the mean of v (a 0/1 array) over n resamples; one rng.choice per resample
    if len(v) < 2: return (None, None)
    idx = np.arange(len(v)); vals = [float(v[rng.choice(idx, len(idx), replace=True)].mean()) for _ in range(n)]
    return (r4(np.percentile(vals, 2.5)), r4(np.percentile(vals, 97.5)))
def col(rs, key): return np.array([r[key] for r in rs])
def block(rs, total):
    return {"n": len(rs), "share": r4(len(rs) / total) if total else None, "encoder_exact": r4(rate(rs, "enc")), "pick_exact": r4(rate(rs, "ok")),
            "pick_ci": boot(col(rs, "ok"), 300), "answered": r4(rate(rs, "ans")), "answered_ci": boot(col(rs, "ans"), 300),
            "accuracy_on_answered": r4(acc_ans(rs))}
def strata_table(R):
    out = {"pooled": block(R, len(R))}
    for name, key in (("family", lambda r: r["family"]), ("precedent", lambda r: "precedent" if r["prec"] else "no_precedent"), ("cna", lambda r: "cna" if r["cna"] else "no_cna"),
                      ("kev", lambda r: "kev" if r["kev"] else "non_kev"), ("window", lambda r: r["window"]), ("precedent_x_cna", lambda r: ("precedent" if r["prec"] else "no_precedent") + "|" + ("cna" if r["cna"] else "no_cna"))):
        g = collections.defaultdict(list)
        for r in R:
            if key(r) is not None: g[key(r)].append(r)
        out[name] = {k: block(v, len(R)) for k, v in sorted(g.items(), key=lambda x: -len(x[1]))}
    return out
A = {"2025": strata_table(R25), "2026": strata_table(R26)}; log("A done")

# ---------- B. standardization
def cell(r): return (r["family"], r["prec"], r["cna"])
def standardize(R_ref, R_new, key):
    ref = collections.defaultdict(list); fam = collections.defaultdict(list)
    for r in R_ref: ref[cell(r)].append(r[key]); fam[r["family"]].append(r[key])
    pooled = np.mean([r[key] for r in R_ref]); ref_m = {k: np.mean(v) for k, v in ref.items()}; fam_m = {k: np.mean(v) for k, v in fam.items()}
    exp = []; fb = collections.Counter()
    for r in R_new:
        k = cell(r)
        if k in ref_m: exp.append(ref_m[k]); fb["cell"] += 1
        elif r["family"] in fam_m: exp.append(fam_m[r["family"]]); fb["family"] += 1
        else: exp.append(pooled); fb["pooled"] += 1
    return float(np.mean(exp)), dict(fb)
# Bootstrap of standardize() on integer codes: cell and family means from bincount (sums of 0/1 are exact, so each mean equals
# np.mean over the same rows), the same cell -> family -> pooled fallback, and np.mean over the expected values in R26 order.
_cid, _fid = {}, {}
c25 = np.array([_cid.setdefault(cell(r), len(_cid)) for r in R25]); c26 = np.array([_cid.setdefault(cell(r), len(_cid)) for r in R26])
f25 = np.array([_fid.setdefault(r["family"], len(_fid)) for r in R25]); f26 = np.array([_fid.setdefault(r["family"], len(_fid)) for r in R26])
def standardize_boot(x25, k25, g25, k26, g26):
    cn = np.bincount(k25, minlength=len(_cid)); cm = np.bincount(k25, weights=x25, minlength=len(_cid)) / np.maximum(cn, 1)
    fn_ = np.bincount(g25, minlength=len(_fid)); fm = np.bincount(g25, weights=x25, minlength=len(_fid)) / np.maximum(fn_, 1)
    return float(np.mean(np.where(cn[k26] > 0, cm[k26], np.where(fn_[g26] > 0, fm[g26], x25.mean()))))
B = {}
for key in ("ok", "ans", "enc"):
    s, fb = standardize(R25, R26, key); a25, a26 = rate(R25, key), rate(R26, key)
    v25, v26 = col(R25, key), col(R26, key); comps = []
    for _ in range(300):
        i25 = rng.choice(len(R25), len(R25), replace=True); i26 = rng.choice(len(R26), len(R26), replace=True)
        x25 = v25[i25].astype(np.float64); sb = standardize_boot(x25, c25[i25], f25[i25], c26[i26], f26[i26])
        comps.append((float(x25.mean()) - sb, sb - float(v26[i26].mean())))
    comps = np.array(comps)
    B[{"ok": "pick_exact", "ans": "answered", "enc": "encoder_exact"}[key]] = {
        "2025_actual": r4(a25), "2026_expected_under_2025_rates": r4(s), "2026_actual": r4(a26), "total_change": r4(a26 - a25),
        "mix_component": r4(s - a25), "mix_ci": [r4(-np.percentile(comps[:, 0], 97.5)), r4(-np.percentile(comps[:, 0], 2.5))],
        "within_stratum_component": r4(a26 - s), "within_ci": [r4(-np.percentile(comps[:, 1], 97.5)), r4(-np.percentile(comps[:, 1], 2.5))], "fallbacks": fb}
log("B done")

# ---------- C. domain classifier, D. importance weighting
fams = sorted(set(r["family"] for r in rows.values()))
def feats(r):
    return [1.0 if r["family"] == f else 0.0 for f in fams] + [float(r["prec"]), float(r["cna"]), math.log1p(r["dlen"]), math.log1p(r["nsec"]), math.log1p(r["schars"])]
X = np.array([feats(r) for r in R25 + R26]); y = np.array([0] * len(R25) + [1] * len(R26)); names = ["fam:" + f for f in fams] + ["precedent", "cna", "log_desc_len", "log_sections", "log_section_chars"]
aucs, pred = [], np.zeros(len(y))
# Serial on purpose: OpenBLAS splits the gradient sums by thread count, so these fits (and the AUC in its fourth decimal) depend
# on the BLAS thread count. One fit at a time at the default thread count reproduces the recorded figures.
for tr, te in StratifiedKFold(5, shuffle=True, random_state=SEED).split(X, y):
    clf = LogisticRegression(max_iter=2000, C=1.0).fit(X[tr], y[tr]); pred[te] = clf.predict_proba(X[te])[:, 1]; aucs.append(roc_auc_score(y[te], pred[te]))
clf = LogisticRegression(max_iter=2000, C=1.0).fit(X, y)
C = {"cv_auc_mean": r4(np.mean(aucs)), "cv_auc_folds": [r4(a) for a in aucs], "covariates": names,
     "coefficients_top": sorted([(n, r4(c)) for n, c in zip(names, clf.coef_[0])], key=lambda x: -abs(x[1]))[:15]}
prior = len(R26) / len(R25); w = np.clip(pred[:len(R25)] / np.maximum(1 - pred[:len(R25)], 1e-6) / prior, 0, W_CLIP)
def wrate(key): return float(np.sum(w * np.array([r[key] for r in R25])) / np.sum(w))
wa = w * np.array([r["ans"] for r in R25]); D = {"weights_clip": W_CLIP, "effective_sample_size": r4(np.sum(w) ** 2 / np.sum(w ** 2)), "weight_max": r4(np.max(w)),
     "reweighted_2025_pick_exact": r4(wrate("ok")), "reweighted_2025_answered": r4(wrate("ans")), "reweighted_2025_encoder_exact": r4(wrate("enc")),
     "reweighted_2025_accuracy_on_answered": r4(float(np.sum(wa * np.array([r["ok"] for r in R25])) / max(np.sum(wa), 1e-9))),
     "actual_2026_pick_exact": r4(rate(R26, "ok")), "actual_2026_answered": r4(rate(R26, "ans")), "actual_2026_encoder_exact": r4(rate(R26, "enc"))}
log("C, D done", C["cv_auc_mean"])

# ---------- E. label-only per family x cna
def within_year_agreement(key):
    ids = E_ids[key]
    if len(ids) < 50: return {"cves": len(ids)}
    Xq = E_X[key]; pairs = []
    for c, j in zip(ids, textsim.rows_argmax(Xq, Xq, np.arange(len(ids))).tolist()):  # nearest other CVE, self excluded
        p = ids[j]; a, b = shg(c), shg(p); jac_ = len(a & b) / max(len(a | b), 1)
        if jac_ >= 0.5: pairs.append(gold[c] == gold[p])
    return {"cves": len(ids), "repeated_text_cves": len(pairs), "self_agreement_exact": r4(np.mean(pairs)) if pairs else None}
def keep_rates(ids):
    cs = [c for c in ids if c in cna]
    if not cs: return {"n_with_cna": 0}
    return {"n_with_cna": len(cs), "exact": r4(np.mean([cna[c] == gold[c] for c in cs])), **{m: r4(np.mean([cna[c][i] == gold[c][i] for c in cs])) for i, m in enumerate(M)}}
def shares(ids): return {m: collections.Counter(gold[c][i] for c in ids) for i, m in enumerate(M)}
E = {}
for F, _ in fam_sizes.most_common(12):
    e = {}
    for year in ("2025", "2026"):
        ids = E_ids[(F, year)]
        e[year] = {"n": len(ids), "self_agreement": within_year_agreement((F, year)), "cna_keep": keep_rates(ids)}
    s25, s26 = shares([c for c in ids25 if rows[c]["family"] == F]), shares([c for c in ids26 if rows[c]["family"] == F]); drift = {}
    for m in M:
        n25, n26 = sum(s25[m].values()), sum(s26[m].values())
        drift[m] = r4(sum(abs(s25[m][v] / max(n25, 1) - s26[m][v] / max(n26, 1)) for v in set(s25[m]) | set(s26[m])) / 2) if n25 and n26 else None
    e["value_share_drift_2025_to_2026"] = drift; E[F] = e
log("E done")

# ---------- F. curves, G. reliability
def curve(rs):
    raw = np.array([r["raw"] for r in rs]); ok = np.array([r["ok"] for r in rs]); o = np.argsort(-raw, kind="stable"); c = ok[o]
    acc = np.cumsum(c) / np.arange(1, len(c) + 1); cov = np.arange(1, len(c) + 1) / len(c)
    pts = [(r4(cov[i]), r4(acc[i])) for i in np.unique(np.linspace(0, len(c) - 1, 101).astype(int))]
    at = {}
    for t in TARGETS:
        wi = np.where(acc >= t)[0]; at[str(t)] = {"coverage": r4(cov[wi[-1]]) if len(wi) else 0.0, "threshold": r4(raw[o][wi[-1]]) if len(wi) else None}
    risk = 1 - acc; aurc = float(np.mean(risk))
    return {"n": len(rs), "coverage_at_accuracy": at, "aurc": r4(aurc), "points": pts}
F = {"global": {"2025": curve(R25), "2026": curve(R26)}, "by_family": {}}
for Fm, _ in fam_sizes.most_common(8):
    F["by_family"][Fm] = {"2025": curve([r for r in R25 if r["family"] == Fm]) if sum(r["family"] == Fm for r in R25) >= 50 else None, "2026": curve([r for r in R26 if r["family"] == Fm])}
def reliability(rs):
    raw = np.array([r["raw"] for r in rs]); ok = np.array([r["ok"] for r in rs]); edges = np.linspace(0, 1, 11); bins = []; ece = 0.0
    for i in range(10):
        m = (raw >= edges[i]) & (raw < edges[i + 1] + (1e-9 if i == 9 else 0))
        if m.any(): bins.append({"bin": f"{edges[i]:.1f}-{edges[i+1]:.1f}", "n": int(m.sum()), "mean_confidence": r4(raw[m].mean()), "accuracy": r4(ok[m].mean())}); ece += m.mean() * abs(raw[m].mean() - ok[m].mean())
    return {"bins": bins, "ece": r4(ece)}
G = {"2025": reliability(R25), "2026": reliability(R26)}; log("F, G done")

# ---------- H. change-point over 2026 scoring month
bym = collections.defaultdict(list)
for r in R26:
    if r["month"]: bym[r["month"]].append(r)
months = sorted(bym); mo = {m: {"n": len(bym[m]), "pick_exact": r4(rate(bym[m], "ok")), "answered": r4(rate(bym[m], "ans")), "accuracy_on_answered": r4(acc_ans(bym[m])), "encoder_exact": r4(rate(bym[m], "enc"))} for m in months}
seq = [(m, r["ok"]) for m in months for r in bym[m]]; vals = np.array([v for _, v in seq], float); lab = [m for m, _ in seq]
first = {m: lab.index(m) for m in months}  # position of each month's first row; fixed across permutations
def best_split(v, labs):
    best = (None, 0.0)
    for i in range(1, len(months)):
        cut = months[i]; k = first[cut]; a, b = v[:k], v[k:]
        if len(a) < 200 or len(b) < 200: continue
        stat = abs(a.mean() - b.mean())
        if stat > best[1]: best = (cut, stat)
    return best
cut, stat = best_split(vals, lab); perm = []
for _ in range(300):
    pv = rng.permutation(vals); perm.append(best_split(pv, lab)[1])
H = {"by_month": mo, "best_split_month": cut, "pick_rate_difference": r4(stat), "permutation_p": r4(np.mean(np.array(perm) >= stat)),
     "pre_post_april15": {w: block([r for r in R26 if r["window"] == w], len(R26)) for w in ("pre", "post")}}
log("H done")
res = {"script": "shift_analysis.py", "seed": SEED, "strata_definition": {"precedent": "nearest prior-era description Jaccard >= 0.5", "cna": "CNA vector at NVD scoring time", "window": "NVD first scoring < 2026-04-15 = pre"},
       "A_strata": A, "B_decomposition": B, "C_domain_classifier": C, "D_importance_weighted_2025": D, "E_labels_only": E, "F_curves": F, "G_reliability": G, "H_changepoint": H, "seconds": round(time.time() - t0)}
json.dump(res, open(OUT, "w"), indent=1)
# ---------- printed table
P = lambda b: "n=%6d enc %.3f pick %.3f ans %.3f acc %s" % (b["n"], b["encoder_exact"], b["pick_exact"], b["answered"], b["accuracy_on_answered"])
print("\n== A. pooled"); [print(" ", y, P(A[y]["pooled"])) for y in ("2025", "2026")]
for s in ("precedent", "cna", "window", "precedent_x_cna"):
    print("== A.", s)
    for k in sorted(set(A["2025"][s]) | set(A["2026"][s])):
        for y in ("2025", "2026"):
            if k in A[y][s]: print("  %-24s %s %s" % (k, y, P(A[y][s][k])))
print("== B. decomposition"); [print(" ", k, json.dumps(v)) for k, v in B.items()]
print("== C. domain classifier AUC", C["cv_auc_mean"], "top coefficients", C["coefficients_top"][:8])
print("== D. reweighted 2025", json.dumps(D))
print("== F. coverage at accuracy"); [print(" ", y, json.dumps(F["global"][y]["coverage_at_accuracy"]), "AURC", F["global"][y]["aurc"]) for y in ("2025", "2026")]
print("== G. reliability ECE 2025", G["2025"]["ece"], "2026", G["2026"]["ece"]); [print("  ", b25["bin"], "2025 n", b25["n"], "acc", b25["accuracy"], "| 2026", next((b["n"] for b in G["2026"]["bins"] if b["bin"] == b25["bin"]), 0), next((b["accuracy"] for b in G["2026"]["bins"] if b["bin"] == b25["bin"]), None)) for b25 in G["2025"]["bins"]]
print("== H. change-point", H["best_split_month"], "diff", H["pick_rate_difference"], "p", H["permutation_p"]); [print("  ", m, json.dumps(v)) for m, v in mo.items()]
print("done", res["seconds"], "s")
