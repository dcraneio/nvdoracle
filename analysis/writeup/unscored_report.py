"""Whole-corpus result for the CVEs NVD has not scored with v3.1 (2026-10-26). Reads the conf_cves.jsonl.gz of every
score.sh chunk folder, the unscored label file (published, nvd_v30) and writes OUT_DIR/conf_unscored.jsonl.gz (all chunks merged) and
OUT_DIR/report.json:
  answered   per published-year bucket: CVEs, whole-vector answered at the 95% line and per-metric answered shares, mean p_exact
  v30        CVEs with NVD's own v3.0 vector (same eight metrics): exact and per-metric agreement of the served vector, precision on the
             whole-vector and per-metric 95% answers, mean p_exact vs the exact rate, by published year
Usage: python3 report.py OUT_DIR LABELS_UNSCORED CHUNK_DIR [CHUNK_DIR ...]"""
import collections, gzip, json, sys
OUT, LAB, chunks = sys.argv[1], sys.argv[2], sys.argv[3:]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
lab = {}
for l in gzip.open(LAB, "rt"):
    r = json.loads(l); lab[r["id"]] = (str(r.get("published") or "")[:4], r.get("nvd_v30"))
def vd(s): return dict(x.split(":") for x in s.split("/") if not x.startswith("CVSS"))
rows = []
with gzip.open(OUT + "/conf_unscored.jsonl.gz", "wt") as fo:
    for d in chunks:
        for l in gzip.open(d + "/conf_cves.jsonl.gz", "rt"):
            fo.write(l); rows.append(json.loads(l))
def bucket(y): return y if y >= "2016" else ("2010-2015" if y >= "2010" else "<2010")
A = collections.defaultdict(lambda: collections.Counter()); V = collections.defaultdict(lambda: collections.Counter())
for r in rows:
    y, v30 = lab[r["id"]]
    for b in (bucket(y), "all"):
        a = A[b]; a["cves"] += 1; a["whole_answered"] += r["answered_95"]; a["p_exact_sum"] += r["p_exact"]
        for m in M:
            a[m + "_answered"] += r["metric_answered_95"][m]
        if v30:
            g, s = vd(v30), vd(r["vector"]); ex = all(g[m] == s[m] for m in M); w = V[b]
            w["cves"] += 1; w["exact"] += ex; w["p_exact_sum"] += r["p_exact"]; w["whole_answered"] += r["answered_95"]; w["whole_answered_right"] += r["answered_95"] and ex
            for m in M:
                ok = g[m] == s[m]; w[m + "_right"] += ok; w[m + "_answered"] += r["metric_answered_95"][m]; w[m + "_answered_right"] += r["metric_answered_95"][m] and ok
def pct(a, b): return round(100 * a / b, 2) if b else None
res = {"cves": len(rows), "chunks": chunks, "answered": {}, "v30": {}}
for b, a in sorted(A.items()):
    n = a["cves"]; res["answered"][b] = {"cves": n, "whole_answered_pct": pct(a["whole_answered"], n), "mean_p_exact_pct": pct(a["p_exact_sum"], n),
                                       **{m + "_answered_pct": pct(a[m + "_answered"], n) for m in M}}
for b, w in sorted(V.items()):
    n = w["cves"]; res["v30"][b] = {"cves": n, "exact_pct": pct(w["exact"], n), "mean_p_exact_pct": pct(w["p_exact_sum"], n),
                                  "whole_answered": w["whole_answered"], "whole_answered_pct": pct(w["whole_answered"], n), "whole_precision_pct": pct(w["whole_answered_right"], w["whole_answered"]),
                                  **{m: {"acc_pct": pct(w[m + "_right"], n), "answered_pct": pct(w[m + "_answered"], n), "precision_pct": pct(w[m + "_answered_right"], w[m + "_answered"])} for m in M}}
json.dump(res, open(OUT + "/report.json", "w"), indent=1)
print(json.dumps({"all": res["answered"].get("all"), "v30_all": res["v30"].get("all")}, indent=1))
