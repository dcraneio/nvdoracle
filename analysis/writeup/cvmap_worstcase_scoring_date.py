#!/usr/bin/env python3
"""Share of CVMAP override rows (NVD's value differs from the CNA's) where NVD took its value for missing details, by NVD scoring
quarter and by year per metric (2026-10-26; read-only, CPU). Rebuilds the series quoted in the 2026-10-18 working
record, whose producing computation was not saved (only era_offset_r1.py's typed constants remain).
Value for missing details (NVD policy: "worst case scenario approach"): AV Network, AC Low, PR None, UI None, C/I/A High; S excluded.
Rows = cvmap_reasons_tally.json rows (one per CNA report x CVE x metric mismatch); duplicates of (CVE, metric) reported, and the
series given both as tallied and deduplicated (first row kept). Quarter = NVD first v3.1 scoring date (cna-asof file nvd_first_31);
rows without one are counted and left out.
Usage: cvmap_worstcase_scoring_date.py TALLY_JSON CNA_ASOF_JSONL_GZ OUT_JSON"""
import collections, gzip, json, sys
TALLY, CNA, OUT = sys.argv[1:4]
WORST = {"AV": "Network", "AC": "Low", "PR": "None", "UI": "None", "C": "High", "I": "High", "A": "High"}
first = {}
for l in gzip.open(CNA, "rt"):
    r = json.loads(l); d = str(r.get("nvd_first_31") or "")
    if len(d) >= 7 and d[:4].isdigit(): first[r["id"]] = d
rows = json.load(open(TALLY))["rows"]
res = {"script": "cvmap_worstcase_scoring_date.py", "rows_tallied": len(rows), "worst_values": WORST}
def series(rs):
    q, y = collections.defaultdict(lambda: [0, 0]), collections.defaultdict(lambda: [0, 0]); nodate = 0
    for r in rs:
        m = r["metric"]
        if m not in WORST: continue
        d = first.get(r["cve"])
        if not d: nodate += 1; continue
        w = r["nvd"] == WORST[m]; qq = "%s-Q%d" % (d[:4], (int(d[5:7]) - 1) // 3 + 1)
        q[qq][0] += 1; q[qq][1] += w; y[(m, d[:4])][0] += 1; y[(m, d[:4])][1] += w
    pct = lambda a: round(100 * a[1] / a[0], 1) if a[0] else None
    return {"rows_without_scoring_date": nodate,
            "by_quarter_pooled": {k: {"rows": v[0], "worst_pct": pct(v)} for k, v in sorted(q.items())},
            "by_year_per_metric": {m: {yy: {"rows": v[0], "worst_pct": pct(v)} for (mm, yy), v in sorted(y.items()) if mm == m} for m in WORST}}
seen, dedup, dups = set(), [], 0
for r in rows:
    k = (r["cve"], r["metric"])
    if k in seen: dups += 1; continue
    seen.add(k); dedup.append(r)
res["duplicate_cve_metric_rows"] = dups
res["as_tallied"] = series(rows); res["deduplicated"] = series(dedup)
json.dump(res, open(OUT, "w"), indent=1)
for tag in ("as_tallied", "deduplicated"):
    s = res[tag]; print(tag, "| rows without scoring date", s["rows_without_scoring_date"])
    print("  quarters:", "  ".join("%s %s%%/%d" % (k, v["worst_pct"], v["rows"]) for k, v in s["by_quarter_pooled"].items() if k >= "2021"))
    for m in ("PR", "C", "I", "A"):
        print("  %-2s" % m, "  ".join("%s %s%%/%d" % (k, v["worst_pct"], v["rows"]) for k, v in s["by_year_per_metric"][m].items() if k >= "2021"))
print("duplicate (CVE, metric) rows:", dups, "of", len(rows))
