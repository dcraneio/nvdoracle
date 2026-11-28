#!/usr/bin/env python3
"""NVD CVMAP rationale vs the gold heads: does the model agree with NVD at the same rate whichever written rule NVD applied?
2026-10-18. Read-only; no fits.
Inputs: the CVMAP tally (rows = per-metric CNA/NVD mismatches with NVD's rationale, plus the full reports for the matched
rows), the gold cross-fit heldout predictions (metric_probs per CVE; OOF for CVEs scored <= 2025), the 2026 one-shot test
predictions, and the reranker picks (OOF picks for training CVEs, calendar-window picks for 2026).
For every CVMAP (CVE, metric) comparison that has a prediction: NVD's CVMAP value, the study label's value for that metric
(sanity: they are the same NVD), the head argmax, the head's probability on NVD's value, the reranker pick's value.
Grouped by metric x rationale (mismatch rows) and metric x "CNA agreed" (matched rows): n, head agreement with NVD, pick
agreement, mean head probability on NVD's value, label agreement. Populations reported separately: <=2025 (OOF) and 2026.
Usage: cvmap_consistency.py OUT_JSON CVMAP_DIR RUN_DIRS(comma) PREC TEST_PREDS OOF_CVES TEST_CVES"""
import collections, glob, gzip, json, os, sys
import numpy as np
OUT, CV, RUNS, PREC, TESTP, OOF, TESTC = sys.argv[1:8]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
VALUES = {"AV": ["N", "A", "L", "P"], "AC": ["L", "H"], "PR": ["N", "L", "H"], "UI": ["N", "R"], "S": ["U", "C"], "C": ["H", "L", "N"], "I": ["H", "L", "N"], "A": ["H", "L", "N"]}
NAME = {"Network": "N", "Adjacent Network": "A", "Local": "L", "Physical": "P", "Low": "L", "High": "H", "None": "N", "Required": "R", "Unchanged": "U", "Changed": "C"}
def vd(s): return {p.split(":")[0]: p.split(":")[1] for p in s.split("/") if ":" in p and p.split(":")[0] in M}
P = {}
for rd in RUNS.split(","):
    for l in gzip.open("%s/final/heldout_%s/heldout_preds.jsonl.gz" % (rd, PREC), "rt"):
        r = json.loads(l); P[r["id"]] = ("train", r["metric_probs"], vd(r["gold"]))
for l in gzip.open(TESTP, "rt"):
    r = json.loads(l); P[r["id"]] = ("2026", r["metric_probs"], vd(r["gold"]))
picks = {}
for f in (OOF, TESTC):
    for l in gzip.open(f, "rt"):
        r = json.loads(l); picks[r["id"]] = vd(r["pick"])
print("preds", len(P), "picks", len(picks), flush=True)
# CVMAP comparisons: every (cve, metric) in every current report, with rationale where CNA != NVD
rows = []
for f in glob.glob(os.path.join(CV, "[0-9]*.json")):
    try: d = json.load(open(f))["response"][0]
    except Exception: continue
    for x in d.get("cvssDetails", []):
        m = x.get("nvdCvssAbbreviation") or x.get("cnaCvssAbbreviation"); cv = NAME.get(x.get("cnaCvssMetricValueName")); nv = NAME.get(x.get("nvdCvssMetricValueName"))
        if m not in M or nv is None: continue
        rows.append((x["cveId"], m, cv, nv, (x.get("rationaleName") or "").strip() if cv != nv else "(CNA agreed)", d["name"]))
print("cvmap comparisons", len(rows), "distinct cves", len({r[0] for r in rows}), flush=True)
G = collections.defaultdict(lambda: {"n": 0, "label_agree": 0, "head_agree": 0, "pick_agree": 0, "prob_sum": 0.0, "n_pick": 0, "cna_agree_head": 0})
seen = set(); missing = collections.Counter()
for cve, m, cv, nv, rat, src in rows:
    if cve not in P: missing[P.get(cve, ("none",))[0]] += 1; continue
    key = (cve, m, src)
    if key in seen: continue
    seen.add(key)
    pop, probs, gold = P[cve]; pr = probs[m]; am = VALUES[m][int(np.argmax(pr))]; pnv = float(pr[VALUES[m].index(nv)]) if nv in VALUES[m] else 0.0
    for k in ((pop, m, rat), (pop, m, "(all mismatches)" if rat != "(CNA agreed)" else rat), ("all", m, rat)):
        g = G[k]; g["n"] += 1; g["label_agree"] += gold.get(m) == nv; g["head_agree"] += am == nv; g["prob_sum"] += pnv
        if cve in picks: g["n_pick"] += 1; g["pick_agree"] += picks[cve].get(m) == nv
        if cv is not None: g["cna_agree_head"] += am == cv
print("missing preds by pop:", dict(missing), "comparisons used", len(seen), flush=True)
out = {"script": "cvmap_consistency.py", "comparisons_used": len(seen), "groups": []}
def row(k, g):
    pop, m, rat = k
    return {"pop": pop, "metric": m, "rationale": rat, "n": g["n"], "label_agree": round(g["label_agree"] / g["n"], 4), "head_agree_nvd": round(g["head_agree"] / g["n"], 4),
            "head_agree_cna": round(g["cna_agree_head"] / g["n"], 4), "pick_agree_nvd": round(g["pick_agree"] / g["n_pick"], 4) if g["n_pick"] else None, "n_pick": g["n_pick"], "head_prob_on_nvd": round(g["prob_sum"] / g["n"], 4)}
out["groups"] = [row(k, g) for k, g in G.items()]
json.dump(out, open(OUT, "w"), indent=1)
for pop in ("train", "2026"):
    print("\n==== population", pop, "(train = OOF, CVEs scored <= 2025)")
    print("%-3s %-58s %6s | %6s %6s %6s | %6s" % ("m", "NVD rationale (CNA->NVD mismatch rows) / CNA agreed", "n", "label", "head", "pick", "p(nvd)"))
    for m in M:
        ks = [k for k in G if k[0] == pop and k[1] == m]
        ks.sort(key=lambda k: (k[2] != "(CNA agreed)", k[2] != "(all mismatches)", -G[k]["n"]))
        for k in ks:
            g = G[k]; r = row(k, g)
            if g["n"] < 20 and k[2] not in ("(CNA agreed)", "(all mismatches)"): continue
            print("%-3s %-58s %6d | %6.3f %6.3f %6s | %6.3f" % (m, k[2][:58], g["n"], r["label_agree"], r["head_agree_nvd"], ("%.3f" % r["pick_agree_nvd"]) if r["pick_agree_nvd"] is not None else "-", r["head_prob_on_nvd"]))
