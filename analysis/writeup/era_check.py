#!/usr/bin/env python3
"""Is NVD's 2026 scoring a new era (a consistent, different standard) or inconsistency (noise)? 2026-10-15; CPU;
read-only on labels, metadata and CNA-as-of files. No model output is used.
(a) Per-metric value shares by NVD scoring era, overall and within the largest assigners (mix held fixed by conditioning on assigner).
(b) Among CVEs with a CNA vector at NVD scoring time: the rate NVD kept the CNA's value, per metric, by era.
(c) Consistency WITHIN an era vs ACROSS the boundary, same method: for each CVE, its nearest other CVE by description (TF-IDF 1-3gram,
    top-1), exact word-3gram Jaccard, agreement of the two NVD vectors (exact and per metric) in the >=0.7 and >=0.5 bands.
    Within-era: pool = same era. Cross: pool = all earlier eras. For eras 2024, 2025, 2026. A new standard shows as within-2026
    agreement as high as within-2025 while cross-boundary agreement is lower; noise shows as within-2026 agreement itself lower.
(d) 2026 by NVD scoring month: per-metric value shares and the CNA keep rate (a step inside the year is a policy change).
Usage: PYTHONPATH=<repo root> python3 analysis/writeup/era_check.py OUT_JSON LABELS META CNA_ASOF"""
import collections, json, gzip, re, sys, time
import numpy as np
from analysis import textsim  # repo root on PYTHONPATH
OUT, LAB, META, CNA = sys.argv[1:5]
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
t0 = time.time()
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
    if r.get("nvd_first_31"): tsc[r["id"]] = str(r["nvd_first_31"])[:7]
ERAS = ["2023", "2024", "2025", "2026"]
ids_by = {e: sorted(c for c in gold if era[c] == e) for e in ERAS}
res = {"script": "era_check.py", "counts": {e: len(v) for e, v in ids_by.items()}}
def shares(cs):
    out = {}
    for i, m in enumerate(M):
        cnt = collections.Counter(gold[c][i] for c in cs); n = sum(cnt.values())
        out[m] = {v: round(k / n, 4) for v, k in sorted(cnt.items())} if n else {}
    return out
# (a)
res["a_value_shares_by_era"] = {e: shares(ids_by[e]) for e in ERAS}
top = [s for s, _ in collections.Counter(src.get(c, "") for c in ids_by["2026"]).most_common(10)]
res["a_value_shares_by_era_within_assigner"] = {s: {e: {"n": sum(1 for c in ids_by[e] if src.get(c) == s), **shares([c for c in ids_by[e] if src.get(c) == s])} for e in ERAS} for s in top}
# (b)
def keep(cs):
    cs = [c for c in cs if c in cna]; out = {"n_with_cna": len(cs)}
    for i, m in enumerate(M): out[m] = round(sum(cna[c][i] == gold[c][i] for c in cs) / len(cs), 4) if cs else None
    out["exact"] = round(sum(cna[c] == gold[c] for c in cs) / len(cs), 4) if cs else None
    return out
res["b_cna_keep_rate_by_era"] = {e: keep(ids_by[e]) for e in ERAS}
res["b_cna_keep_rate_by_era_within_assigner"] = {s: {e: keep([c for c in ids_by[e] if src.get(c) == s]) for e in ERAS} for s in top}
# (c) TF-IDF fits for all six searches side by side; nearest neighbour per query from textsim (bit-identical to the dense argmax)
P3 = dict(ngram_range=(1, 3), sublinear_tf=True, min_df=2, max_features=600000, dtype=np.float32)
nd = {c: norm(desc[c]) for c in gold}
def nn_agree(query_ids, pool_ids, Xq, Xp, exclude_self):
    pos = {c: i for i, c in enumerate(pool_ids)}; rows = []
    J = textsim.rows_argmax(Xq, Xp, [pos.get(c, -1) for c in query_ids] if exclude_self else None)
    for c, j in zip(query_ids, J.tolist()):
        p = pool_ids[j]; a, b = shg(c), shg(p); jac = len(a & b) / max(len(a | b), 1)
        rows.append((jac, gold[c] == gold[p], [gold[c][i] == gold[p][i] for i in range(8)]))
    out = {}
    for name, lo in (("identical", 0.999), (">=0.9", 0.9), (">=0.7", 0.7), (">=0.5", 0.5)):
        sel = [r for r in rows if r[0] >= lo]; n = len(sel)
        out[name] = {"cves": n, "share": round(n / len(query_ids), 4), "exact_agreement": round(sum(r[1] for r in sel) / n, 4) if n else None,
                     "per_metric": {m: round(sum(r[2][i] for r in sel) / n, 4) for i, m in enumerate(M)} if n else None}
    return out
specs = []
for e in ("2024", "2025", "2026"):
    prior = sorted(c for c in gold if era[c] < e)
    specs += [(e, "within_era", ids_by[e], True), (e, "cross_to_prior_eras", prior, False)]
mats = textsim.tfidf_many([(P3, [nd[c] for c in pool], [nd[c] for c in ids_by[e]]) for e, _, pool, _ in specs])
res["c_consistency"] = {}
for (e, name, pool, excl), (Xp, Xq) in zip(specs, mats):
    res["c_consistency"].setdefault(e, {})[name] = nn_agree(ids_by[e], pool, Xq, Xp, excl)
    if name == "cross_to_prior_eras":
        print(e, "within", json.dumps(res["c_consistency"][e]["within_era"][">=0.7"]), "cross", json.dumps(res["c_consistency"][e]["cross_to_prior_eras"][">=0.7"]), round(time.time() - t0), "s", flush=True)
# (d)
bym = collections.defaultdict(list)
for c in ids_by["2026"]:
    if c in tsc: bym[tsc[c]].append(c)
res["d_2026_by_scoring_month"] = {mo: {"n": len(cs), "shares": shares(cs), "cna_keep": keep(cs), "assigner_top3": dict(collections.Counter(src.get(c, "") for c in cs).most_common(3))} for mo, cs in sorted(bym.items())}
res["seconds"] = round(time.time() - t0)
json.dump(res, open(OUT, "w"), indent=1); print("done", res["seconds"], "s")
