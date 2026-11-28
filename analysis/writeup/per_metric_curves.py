#!/usr/bin/env python3
"""Per-metric judgments: risk-coverage per CVSS metric from the encoder heads' own probabilities, and the reranker pick's per-metric
accuracy. 2026-10-18. Read-only; no fits.
For each CVE and metric: the head's argmax value, its probability (confidence), and whether it equals NVD's value. Per metric and per
population: accuracy at full coverage, coverage at accuracy bars 0.95 / 0.90 (largest confidence-ranked prefix meeting the bar), AURC,
accuracy of the reranker pick on that metric, and -- the assembled view -- the share of CVEs whose eight metrics are all answered at
their per-metric 0.95 lines, and the exact-vector accuracy of that set. Populations: training OOF by NVD scoring year (2023, 2024,
2025, all), and the 2026 test set (one-shot picks of record).
Usage: per_metric_curves.py OUT_JSON LABELS RUN_DIRS(comma) PREC OOF_CVES TEST_PREDS TEST_CVES"""
import gzip, json, sys, collections
import numpy as np
OUT, LAB, RUNS, PREC, OOF, TESTP, TESTC = sys.argv[1:8]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
VALUES = {"AV": ["N", "A", "L", "P"], "AC": ["L", "H"], "PR": ["N", "L", "H"], "UI": ["N", "R"], "S": ["U", "C"], "C": ["H", "L", "N"], "I": ["H", "L", "N"], "A": ["H", "L", "N"]}
def vd(s): return tuple(p.split(":")[1] for p in s.split("/") if ":" in p and p.split(":")[0] in M)
era = {}
for l in gzip.open(LAB, "rt"):
    r = json.loads(l); era[r["id"]] = str(r.get("era"))
def load_preds(files):
    P = {}
    for f in files:
        for l in gzip.open(f, "rt"):
            r = json.loads(l); P[r["id"]] = (r["metric_probs"], vd(r["gold"]))
    return P
train = load_preds(["%s/final/heldout_%s/heldout_preds.jsonl.gz" % (rd, PREC) for rd in RUNS.split(",")])
test = load_preds([TESTP])
picks = {}
for f in (OOF, TESTC):  # test picks override OOF picks for the same id
    for r in map(json.loads, gzip.open(f, "rt")): picks[r["id"]] = vd(r["pick"])
def cov(conf, ok, bar):
    o = np.argsort(-conf, kind="stable"); acc = np.cumsum(ok[o]) / np.arange(1, len(o) + 1); w = np.flatnonzero(acc >= bar)
    return (round((w[-1] + 1) / len(o), 4), float(conf[o][w[-1]])) if len(w) else (0.0, None)
def analyze(P, ids, label):
    out = {"cves": len(ids), "per_metric": {}}; lines = {}; conf_all = {}; ok_all = {}
    for mi, m in enumerate(M):
        pr = np.array([P[c][0][m] for c in ids], dtype=float).reshape(len(ids), len(VALUES[m]))  # head probabilities, one row per CVE
        conf = pr.max(1); am = [VALUES[m][j] for j in pr.argmax(1).tolist()]  # max and first argmax per row, as per list
        ok = np.array([a == P[c][1][mi] for a, c in zip(am, ids)], float); pk = np.array([picks[c][mi] == P[c][1][mi] for c in ids], float)
        o = np.argsort(-conf, kind="stable"); acc = np.cumsum(ok[o]) / np.arange(1, len(o) + 1)
        c95, l95 = cov(conf, ok, 0.95); c90, _ = cov(conf, ok, 0.90); c99, _ = cov(conf, ok, 0.99)
        out["per_metric"][m] = {"head_argmax_accuracy": round(float(ok.mean()), 4), "reranker_pick_accuracy": round(float(pk.mean()), 4),
                                "coverage_at_0.99": c99, "coverage_at_0.95": c95, "coverage_at_0.90": c90, "line_0.95": round(l95, 4) if l95 else None,
                                "aurc": round(float(np.mean(1 - acc)), 4), "acc_at_50pct": round(float(acc[len(o) // 2 - 1]), 4), "acc_at_80pct": round(float(acc[int(len(o) * 0.8) - 1]), 4)}
        lines[m] = l95; conf_all[m] = conf; ok_all[m] = ok
    # assembled: a CVE is fully answered when every metric clears its own 0.95 line
    full = np.ones(len(ids), bool); n_ans = np.zeros(len(ids), int)
    for m in M:
        a = conf_all[m] >= (lines[m] if lines[m] is not None else 2); full &= a; n_ans += a
    exact = np.array([all(ok_all[m][i] for m in M) for i in range(len(ids))])
    out["assembled"] = {"all8_answered_share": round(float(full.mean()), 4), "exact_vector_acc_on_all8": round(float(exact[full].mean()), 4) if full.any() else None,
                        "metrics_answered_per_cve_mean": round(float(n_ans.mean()), 3), "share_with_>=7_answered": round(float((n_ans >= 7).mean()), 4),
                        "exact_vector_acc_overall_head_argmax": round(float(exact.mean()), 4), "answered_metric_accuracy": round(float(np.mean([ok_all[m][conf_all[m] >= (lines[m] or 2)].mean() for m in M])), 4)}
    return out
res = {"script": "per_metric_curves.py"}
ids_all = sorted(train)
for y in ("2023", "2024", "2025"):
    ids = [c for c in ids_all if era.get(c) == y]; res["train_" + y] = analyze(train, ids, y)
res["train_all"] = analyze(train, ids_all, "all"); res["test_2026"] = analyze(test, sorted(test), "2026")
json.dump(res, open(OUT, "w"), indent=1)
for pop in ("train_2025", "train_all", "test_2026"):
    r = res[pop]; print("== %s (n %d)" % (pop, r["cves"]))
    print("%-4s %8s %8s | %7s %7s %7s | %7s %7s %7s" % ("m", "head", "rerank", "cov99", "cov95", "cov90", "acc@50", "acc@80", "aurc"))
    for m in M:
        x = r["per_metric"][m]; print("%-4s %8.4f %8.4f | %7.4f %7.4f %7.4f | %7.4f %7.4f %7.4f" % (m, x["head_argmax_accuracy"], x["reranker_pick_accuracy"], x["coverage_at_0.99"], x["coverage_at_0.95"], x["coverage_at_0.90"], x["acc_at_50pct"], x["acc_at_80pct"], x["aurc"]))
    print("assembled:", json.dumps(r["assembled"]))
