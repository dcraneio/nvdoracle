#!/usr/bin/env python3
"""Gold encoder folds vs v2 cross-fit folds on the CVEs the v2 cross-fit held out (2026-10-26; read-only, CPU).
Each model's own held-out argmax vector ("pred") per CVE, bf16 held-out scoring for both; NVD vector from the canonical labels file.
Rebuilds the comparison quoted in the 2026-10-16 working record (gold 63.72% vs v2 62.31% on 115,581 CVEs), whose file was not saved.
Reports exact vector and per metric, CVE counts gained / lost, per v2 fold, and how often each run's own "gold" field differs from
the labels file. Usage: gold_vs_prior_crossfit.py RUNS_DIR LABELS OUT_JSON"""
import gzip, json, sys
RUNS, LAB, OUT = sys.argv[1:4]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
def vd(s): return dict(p.split(":") for p in s.split("/") if ":" in p and p.split(":")[0] in M)
nvd = {}
for l in gzip.open(LAB, "rt"):
    r = json.loads(l)
    if r.get("vector"): nvd[r["id"]] = vd(r["vector"])
def load(name, folds):
    out = {}
    for f in folds:
        for l in gzip.open("%s/%s-fold%d/final/heldout_bf16/heldout_preds.jsonl.gz" % (RUNS, name, f), "rt"):
            r = json.loads(l); out[r["id"]] = (vd(r["pred"]), vd(r["gold"]), f)
    return out
v2, gold = load("crossfit-v2", range(5)), load("gold-20261014", range(5))
ids = sorted(c for c in v2 if c in gold and c in nvd)
res = {"script": "gold_vs_prior_crossfit.py", "v2_heldout": len(v2), "gold_heldout": len(gold), "common_with_label": len(ids),
       "v2_own_gold_differs_from_labels": sum(v2[c][1] != nvd[c] for c in ids), "gold_own_gold_differs_from_labels": sum(gold[c][1] != nvd[c] for c in ids)}
def cmp(sel):
    r = {}
    for k in ["exact"] + M:
        okv = [(v2[c][0] == nvd[c]) if k == "exact" else (v2[c][0][k] == nvd[c][k]) for c in sel]
        okg = [(gold[c][0] == nvd[c]) if k == "exact" else (gold[c][0][k] == nvd[c][k]) for c in sel]
        gain = sum(g and not v for g, v in zip(okg, okv)); loss = sum(v and not g for g, v in zip(okg, okv)); n = len(sel)
        r[k] = {"v2_pct": round(100 * sum(okv) / n, 2), "gold_pct": round(100 * sum(okg) / n, 2), "diff_points": round(100 * (sum(okg) - sum(okv)) / n, 2),
                "gold_gains": gain, "gold_losses": loss, "net": gain - loss}
    return r
res["all"] = cmp(ids); res["by_v2_fold"] = {str(f): cmp([c for c in ids if v2[c][2] == f]) for f in range(5)}
json.dump(res, open(OUT, "w"), indent=1)
print({k: v for k, v in res.items() if not isinstance(v, dict)})
for k, v in res["all"].items(): print("%-5s v2 %s  gold %s  diff %+.2f  net %+d (+%d/-%d)" % (k, v["v2_pct"], v["gold_pct"], v["diff_points"], v["net"], v["gold_gains"], v["gold_losses"]))
print("exact by v2 fold:", {f: v["exact"]["diff_points"] for f, v in res["by_v2_fold"].items()})
