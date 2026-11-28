#!/usr/bin/env python3
"""Out-of-fold check of the current confidence lines (2026-10-26; read-only, CPU).
A: apply the production lines (lines.json) to all 138,785 out-of-fold CVEs: answered and precision, whole vector and per metric,
   overall, 2025-scored, and by era segment. In-sample by construction (the lines were fit on these rows).
B: out of time within training: refit lines with confidence.lines_for on CVEs NVD scored through 2024, apply them to the 2025-scored
   CVEs. Same rows, same confidences; only the data the lines are fit on changes.
Serve vector rebuilt exactly as confidence.fit does (pm-r1 overrides gold at >= X). Scoring year = the era field of the OOF file.
Usage: conf_oof.py OOF_COMPOSED PM_OOF_CVES PM_ROWS_OOF LINES_JSON OUT_JSON"""
import json, sys
import numpy as np
from analysis.reranker.gold.common import M, by_id, vd
from analysis.reranker.gold.confidence import value_probs, segment, lines_for, line_of

oof_path, pm_path, rows_path, lines_path, out = sys.argv[1:6]
LJ = json.load(open(lines_path)); X = LJ["x"]; L = LJ["lines"]
og, pm = by_id(oof_path), by_id(pm_path); P = value_probs(rows_path); ids = sorted(c for c in og if c in pm); n = len(ids)
conf = np.zeros((n, len(M))); ok = np.zeros((n, len(M)), bool); fam = np.empty(n, object); seg = np.empty(n, object)
raw = np.zeros(n); yr = np.empty(n, object)
for k, c in enumerate(ids):
    g, nv = vd(og[c]["pick"]), vd(og[c]["nvd"]); pk, pc = pm[c]["pick"], pm[c]["conf"]
    for j, m in enumerate(M):
        s = pk[m] if (pk[m] != g[j] and pc[m] >= X) else g[j]; conf[k, j] = P[(c, j, s)]; ok[k, j] = s == nv[j]
    raw[k] = float(og[c]["raw"]); fam[k] = og[c]["family"]; seg[k] = segment(og[c]["family"], og[c]["published"]); yr[k] = str(og[c]["era"])
whole = raw * conf.prod(1); exact = ok.all(1); fam = fam.astype(str); seg = seg.astype(str); yr = yr.astype(str)
cols = {"whole": (whole, exact), **{m: (conf[:, j], ok[:, j]) for j, m in enumerate(M)}}


def answered(lines, idx):
    return {k: np.array([v[0][i] >= line_of(lines[k], fam[i], seg[i]) for i in idx], bool) for k, v in cols.items()}


def rep(ans, idx):
    r = {}
    for k, (sc, o) in cols.items():
        a = ans[k]; okk = o[idx]
        r[k] = {"answered": int(a.sum()), "answered_pct": round(100 * float(a.mean()), 2),
                "precision_pct": round(100 * float(okk[a].mean()), 2) if a.any() else None, "accuracy_all_pct": round(100 * float(okk.mean()), 2)}
    return r


def fitlines(idx):
    return {"whole": lines_for(whole[idx], exact[idx], fam[idx], seg[idx]),
            **{m: lines_for(conf[idx, j], ok[idx, j], fam[idx], seg[idx]) for j, m in enumerate(M)}}


allidx = np.arange(n); i25 = np.flatnonzero(yr == "2025"); ile24 = np.flatnonzero(yr <= "2024")
res = {"script": "conf_oof.py", "lines_json": lines_path, "x": X, "cves": n, "cves_2025": int(len(i25)), "cves_le2024": int(len(ile24))}
Lall = fitlines(allidx)
res["refit_matches_production"] = all(abs(Lall[k]["global"] - L[k]["global"]) < 1e-12 and set(Lall[k]["segment"]) == set(L[k]["segment"])
                                      and all(abs(Lall[k]["segment"][s] - L[k]["segment"][s]) < 1e-12 for s in L[k]["segment"]) for k in L)
A = answered(L, allidx)
res["A_production_lines"] = {"all": rep(A, allidx), "scored_2025": rep({k: v[i25] for k, v in A.items()}, i25)}
for e in sorted(set(s.split("|")[1] for s in seg)):
    ie = np.flatnonzero(np.array([s.endswith("|" + e) for s in seg]))
    res["A_production_lines"]["era " + e] = rep({k: v[ie] for k, v in A.items()}, ie)
L24 = fitlines(ile24)
res["B_lines_fit_le2024_applied_2025"] = rep(answered(L24, i25), i25)
with open(out, "w") as f:
    json.dump(res, f, indent=1)


def show(tag, r):
    print(tag)
    print("   " + "  ".join("%s %s%% @ %s%%" % (k, v["answered_pct"], v["precision_pct"]) for k, v in r.items()))


print("refit matches production lines:", res["refit_matches_production"], "| cves", n, "| 2025", len(i25), "| <=2024", len(ile24))
show("A all OOF, production lines", res["A_production_lines"]["all"])
show("A 2025-scored, production lines (in sample)", res["A_production_lines"]["scored_2025"])
show("B 2025-scored, lines fit on <=2024 only (out of time)", res["B_lines_fit_le2024_applied_2025"])
