#!/usr/bin/env python3
"""Standing per-CVE text-tier inventory for one clean sections file. 2026-10-08.

Tier rules are identical to analysis/text_tiers.py (CVE record excluded; THIN = 300 CVE-specific chars):
  no_reference_text | shared_only | thin_specific | substantial
Writes:
  OUT_PARQUET  one row per NVD-labeled CVE: cve, split, tier, specific_chars, shared_chars
  OUT_JSON     tier counts by split; no-text reasons; no-text CVEs by (host, pull_group), all hosts
Read-only on inputs. Usage (venv-refs python, duckdb):
  python analysis/cve_tiers_inventory.py OUT_PARQUET OUT_JSON CLEAN_SECTIONS LABELS SPLIT INVENTORY_PAIRS
Rows go to DuckDB as one pyarrow table (same output as row-by-row inserts); gzip inputs are read through pigz.
"""
import collections, hashlib, json, os, sys

import duckdb
import pyarrow as pa

from harness.refs import gzpipe

THIN = 300
SHARED = ("shared_attributed", "shared", "table_row")
ORDER = ["no_reference_text", "shared_only", "thin_specific", "substantial"]


def jl(p):
    with gzpipe.open_read(p) as f:
        for l in f:
            if l.strip():
                yield json.loads(l)


def main():
    OUT_PQ, OUT_JS, SEC, LAB, SPLIT, PAIRS = sys.argv[1:7]
    with open(SPLIT) as f:
        sp = json.load(f)["ids"]
    split_of = {c: k for k in ("train", "val", "test", "ctivsp") for c in sp[k]}
    lab = {r["id"] for r in jl(LAB)}
    spec, shared = collections.Counter(), collections.Counter()
    for r in jl(SEC):
        c = r["cve"]
        if c not in lab or r["stage"] == "cvelist":
            continue
        (shared if r.get("method") in SHARED else spec)[c] += len(r["text"])
    rows = []
    for c in sorted(lab):
        t = ("substantial" if spec[c] >= THIN else "thin_specific" if spec[c] > 0
             else "shared_only" if shared[c] > 0 else "no_reference_text")
        rows.append((c, split_of.get(c, "other"), t, spec[c], shared[c]))
    con = duckdb.connect()
    rows_tbl = pa.table({"cve": pa.array([r[0] for r in rows], pa.string()), "split": pa.array([r[1] for r in rows], pa.string()),
                         "tier": pa.array([r[2] for r in rows], pa.string()), "specific_chars": pa.array([r[3] for r in rows], pa.int64()),
                         "shared_chars": pa.array([r[4] for r in rows], pa.int64())})  # one table, same columns and order
    con.execute("CREATE TABLE t AS SELECT cve::VARCHAR AS cve, split::VARCHAR AS split, tier::VARCHAR AS tier, specific_chars::BIGINT AS specific_chars, shared_chars::BIGINT AS shared_chars FROM rows_tbl")
    con.execute(f"COPY t TO '{OUT_PQ}' (FORMAT PARQUET)")
    con.execute(f"CREATE VIEW p AS SELECT * FROM '{PAIRS}' WHERE nvd_labeled=1")

    def q(sql):
        cur = con.execute(sql)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    tiers = {s: {k: 0 for k in ORDER} for s in ("train", "val", "test", "ctivsp", "other", "all")}
    for _, s, t, _, _ in rows:
        tiers[s][t] += 1
        tiers["all"][t] += 1
    why = q("""SELECT reason, count(*) cves FROM (
      SELECT t.cve, CASE WHEN count(p.url) = 0 THEN 'no NVD reference URLs'
        WHEN bool_and(p.pull_group IN ('out_aggregator','patchstack','out_sap')) THEN 'only ruled-out sources (aggregator/Patchstack/SAP)'
        WHEN bool_or(p.fetch_status = 'ok') THEN 'fetched, but no usable section'
        WHEN bool_or(p.fetch_status = 'failed') THEN 'fetches failed'
        ELSE 'never fetched (deferred/not planned)' END reason
      FROM t LEFT JOIN p USING (cve) WHERE t.tier='no_reference_text' GROUP BY t.cve) GROUP BY 1 ORDER BY 2 DESC""")
    hosts = q("""SELECT p.host, p.pull_group, count(DISTINCT t.cve) cves FROM t JOIN p USING (cve)
                 WHERE t.tier='no_reference_text' GROUP BY 1,2 ORDER BY 3 DESC, 1""")
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    res = {"script_sha256": own,
           "sections": SEC, "labels": LAB, "split": SPLIT, "inventory_pairs": PAIRS, "thin_chars": THIN,
           "unit": "NVD-labeled CVEs", "tiers": tiers, "no_text_why": why,
           "no_text_hosts_note": "CVEs counted once per (host, pull_group) they have a reference URL on; a CVE with URLs on several hosts appears under each",
           "no_text_hosts": hosts}
    with open(OUT_JS, "w") as f:
        json.dump(res, f, indent=1)
    for s in ("train", "val", "test", "ctivsp", "all"):
        print(s, tiers[s], sum(tiers[s].values()))
    print("why no text:", json.dumps(why))
    for h in hosts[:20]:
        print(f"{h['cves']:>6}  {h['host']}  ({h['pull_group']})")


if __name__ == "__main__":
    main()
