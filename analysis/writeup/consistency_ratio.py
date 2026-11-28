#!/usr/bin/env python3
"""System performance relative to NVD's own self-consistency, on the same CVEs (2026-10-16; CPU; read-only).
For each scoring era: CVEs with a within-era near-duplicate (nearest other CVE of the same era by TF-IDF 1-3gram, exact word-3gram
Jaccard >= band). On exactly those CVEs: NVD's agreement with its own near-duplicate (exact vector), the gold system's pick accuracy,
answered share and accuracy on answered, and the ratios pick/agreement and answered/agreement. Eras <= 2025 use the five-fold
out-of-fold reranker (thresholds_gold_cves); 2026 uses the full model + fit-all-folds reranker (apply_gold2026v_cves).
Usage: PYTHONPATH=<repo root> python3 analysis/writeup/consistency_ratio.py OUT_JSON LABELS THRESH_CVES APPLY_CVES"""
import collections, gzip, json, re, sys, time
import numpy as np
from analysis import textsim  # repo root on PYTHONPATH
OUT, LAB, TH, AP = sys.argv[1:5]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
def vd(s): return tuple(p.split(":")[1] for p in s.split("/") if ":" in p and p.split(":")[0] in M)
def norm(s): return re.sub(r"\s+", " ", s.lower()).strip()
def shingles(s):
    w = norm(s).split(); return set(zip(w, w[1:], w[2:])) if len(w) >= 3 else {tuple(w)}
_sh = {}
def shg(c):  # shingles per CVE, built once
    v = _sh.get(c)
    if v is None: v = _sh[c] = shingles(desc[c])
    return v
t0 = time.time(); desc, gold, era = {}, {}, {}
for l in gzip.open(LAB, "rt"):
    r = json.loads(l); desc[r["id"]] = r["desc"]; gold[r["id"]] = vd(r["vector"]); era[r["id"]] = str(r.get("era"))
sysr = {}
for l in gzip.open(TH, "rt"):
    r = json.loads(l); sysr[r["id"]] = (r["ok"], r["answered"]["FE"])
for l in gzip.open(AP, "rt"):
    r = json.loads(l); sysr[r["id"]] = (r["ok"], r["answered"])
res = {}
ERAS = ["2021", "2022", "2023", "2024", "2025", "2026"]
ids_by = {e: sorted(c for c in gold if era[c] == e and c in sysr) for e in ERAS}
P3 = dict(ngram_range=(1, 3), sublinear_tf=True, min_df=2, max_features=600000, dtype=np.float32)
mats = textsim.tfidf_many([(P3, [norm(desc[c]) for c in ids_by[e]], None) for e in ERAS])  # one fit per era, side by side
for e, (X, _) in zip(ERAS, mats):
    ids = ids_by[e]; rows = []
    J = textsim.rows_argmax(X, X, np.arange(len(ids)))  # nearest other CVE of the era (self excluded), as the dense argmax
    for c, j in zip(ids, J.tolist()):
        p = ids[j]; a, b = shg(c), shg(p); jac = len(a & b) / max(len(a | b), 1)
        rows.append((c, jac, gold[c] == gold[p]))
    out = {"cves": len(ids)}
    allok = np.mean([sysr[c][0] for c in ids]); allans = np.mean([sysr[c][1] for c in ids])
    out["all_cves"] = {"pick": round(float(allok), 4), "answered": round(float(allans), 4)}
    for name, lo in (("jaccard>=0.7", 0.7), ("jaccard>=0.5", 0.5)):
        sel = [r for r in rows if r[1] >= lo]; n = len(sel)
        if not n: continue
        agree = sum(r[2] for r in sel) / n; ok = sum(sysr[r[0]][0] for r in sel) / n; ans = [r for r in sel if sysr[r[0]][1]]
        acc = sum(sysr[r[0]][0] for r in ans) / len(ans) if ans else None
        out[name] = {"cves": n, "share_of_era": round(n / len(ids), 4), "nvd_self_agreement": round(agree, 4), "system_pick": round(ok, 4),
                     "system_answered": round(len(ans) / n, 4), "system_accuracy_on_answered": round(acc, 4) if acc is not None else None,
                     "pick_over_agreement": round(ok / agree, 3), "answered_over_agreement": round(len(ans) / n / agree, 3)}
    res[e] = out; print(e, json.dumps(out), round(time.time() - t0), "s", flush=True)
json.dump(res, open(OUT, "w"), indent=1)
