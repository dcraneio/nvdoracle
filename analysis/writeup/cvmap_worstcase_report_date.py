#!/usr/bin/env python3
"""cvmap_worstcase_scoring_date.py with the date taken from the CVMAP report itself (2026-10-26; read-only, CPU).
cvmap_worstcase_scoring_date bins by NVD's first v3.1 scoring date from the 2026-09-26 pull (375 rows have none, and nothing after September 2026 can appear);
this script bins by each comparison's nvdCreated field (NVD's date for the assessment in the CVMAP report), which covers every row and runs to
the report fetch (2026-10-18). Rows = metric comparisons where the CNA's value name differs from NVD's, read from the raw reports;
first occurrence of (CVE, metric) kept. Value for missing details: AV Network, AC Low, PR None, UI None, C/I/A High; S excluded.
Usage: cvmap_worstcase_report_date.py CVMAP_REPORT_DIR OUT_JSON"""
import collections, glob, json, os, sys
DIR, OUT = sys.argv[1:3]
WORST = {"AV": "Network", "AC": "Low", "PR": "None", "UI": "None", "C": "High", "I": "High", "A": "High"}
rows, seen, dups, reports = [], set(), 0, 0
for f in sorted(glob.glob(os.path.join(DIR, "[0-9]*.json"))):
    try: d = json.load(open(f))["response"][0]
    except Exception: continue
    reports += 1
    for x in d.get("cvssDetails", []):
        m = x.get("nvdCvssAbbreviation"); a, b = x.get("cnaCvssMetricValueName"), x.get("nvdCvssMetricValueName")
        if not m or a is None or b is None or a == b: continue
        k = (x["cveId"], m)
        if k in seen: dups += 1; continue
        seen.add(k); rows.append((m, b, str(x.get("nvdCreated") or "")))
q, y = collections.defaultdict(lambda: [0, 0]), collections.defaultdict(lambda: [0, 0]); nodate = 0
for m, b, d in rows:
    if m not in WORST: continue
    if len(d) < 7: nodate += 1; continue
    w = b == WORST[m]; qq = "%s-Q%d" % (d[:4], (int(d[5:7]) - 1) // 3 + 1)
    q[qq][0] += 1; q[qq][1] += w; y[(m, d[:4])][0] += 1; y[(m, d[:4])][1] += w
pct = lambda a: round(100 * a[1] / a[0], 1) if a[0] else None
res = {"script": "cvmap_worstcase_report_date.py", "reports": reports, "mismatch_rows": len(rows), "duplicate_cve_metric_rows": dups, "rows_without_date": nodate,
       "by_quarter_pooled": {k: {"rows": v[0], "worst_pct": pct(v)} for k, v in sorted(q.items())},
       "by_year_per_metric": {m: {yy: {"rows": v[0], "worst_pct": pct(v)} for (mm, yy), v in sorted(y.items()) if mm == m} for m in WORST}}
json.dump(res, open(OUT, "w"), indent=1)
print({k: v for k, v in res.items() if not isinstance(v, dict)})
print("quarters:", "  ".join("%s %s%%/%d" % (k, v["worst_pct"], v["rows"]) for k, v in res["by_quarter_pooled"].items() if k >= "2021"))
for m in ("PR", "C", "I", "A", "AV"):
    print("%-2s" % m, "  ".join("%s %s%%/%d" % (k, v["worst_pct"], v["rows"]) for k, v in res["by_year_per_metric"][m].items() if k >= "2021"))
