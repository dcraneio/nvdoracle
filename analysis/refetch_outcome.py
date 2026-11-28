#!/usr/bin/env python3
"""Tier transitions for a rebuilt clean sections file vs the 2026-10-08 one. 2026-10-09. Read-only.

Inputs: OLD / NEW per-CVE tier parquets (cve_tiers_inventory.py), FETCH_LIMITED json (CVE list: no-text CVEs whose in-scope URLs
had all failed or never been fetched). Unit: NVD-labeled CVEs.
Writes OUT_JSON: tier counts old/new (all labeled CVEs), old->new transition matrix (all, and the fetch-limited subset), and
OUT_JSON.cves.parquet (cve, old_tier, new_tier, fetch_limited).
Usage (venv python, duckdb): python analysis/refetch_outcome.py OUT_JSON OLD_TIERS NEW_TIERS FETCH_LIMITED_JSON [LABEL]
The per-CVE table goes to DuckDB as one pyarrow table.
"""
import collections, hashlib, json, os, sys

import duckdb
import pyarrow as pa

ORDER = ["no_reference_text", "shared_only", "thin_specific", "substantial"]


def main():
    OUT, OLD, NEW, FL = sys.argv[1:5]
    LABEL = sys.argv[5] if len(sys.argv) > 5 else ""
    con = duckdb.connect()
    old = dict(con.execute(f"SELECT cve, tier FROM '{OLD}'").fetchall())
    new = dict(con.execute(f"SELECT cve, tier FROM '{NEW}'").fetchall())
    with open(FL) as f:
        fl = set(json.load(f))
    def matrix(cves):
        m = {a: {b: 0 for b in ORDER} for a in ORDER}
        for c in cves:
            if c in old and c in new:
                m[old[c]][new[c]] += 1
        return m
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    res = {"script_sha256": own, "label": LABEL, "old": OLD, "new": NEW,
           "unit": "NVD-labeled CVEs",
           "tiers_old": {t: sum(1 for v in old.values() if v == t) for t in ORDER},
           "tiers_new": {t: sum(1 for v in new.values() if v == t) for t in ORDER},
           "transitions_all": matrix(old), "transitions_fetch_limited": matrix(fl),
           "fetch_limited_cves": len(fl),
           "fetch_limited_new_tiers": dict(collections.Counter(new.get(c) for c in fl))}
    with open(OUT, "w") as f:
        json.dump(res, f, indent=1)
    cs = sorted(set(old) | set(new))
    rows_tbl = pa.table({"cve": pa.array(cs, pa.string()), "old_tier": pa.array([old.get(c) for c in cs], pa.string()),
                         "new_tier": pa.array([new.get(c) for c in cs], pa.string()), "fetch_limited": pa.array([c in fl for c in cs], pa.bool_())})
    con.execute("CREATE TABLE t AS SELECT cve::VARCHAR AS cve, old_tier::VARCHAR AS old_tier, new_tier::VARCHAR AS new_tier, fetch_limited::BOOLEAN AS fetch_limited FROM rows_tbl")
    con.execute(f"COPY t TO '{OUT}.cves.parquet' (FORMAT PARQUET)")
    print(json.dumps({k: v for k, v in res.items() if not k.startswith("transitions")}, indent=1))
    for name in ("transitions_all", "transitions_fetch_limited"):
        print(name, "(rows old tier, columns new tier)")
        for a in ORDER:
            print(f"  {a:18}", " ".join(f"{res[name][a][b]:>7}" for b in ORDER))


if __name__ == "__main__":
    main()
