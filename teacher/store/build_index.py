"""Index layer of the teacher evidence store (2026-10-11; one module 2026-10-25). From the base layer, the
NVD reference map and the evidence packets, writes:
  index/attach.parquet   cve, doc_id, doc_seq: every (CVE, document) pair the cleaner considers -- a reference document attaches
                         to its fetch CVEs (upper-cased) plus every CVE whose NVD record cites its URL; a bulk document to its one
                         CVE (as clean_evidence.py does). doc_seq = the document's row in the evidence docs (a base part's first
                         document row, from its name part-<row:09d>, plus the row within the part).
  index/packets.parquet  the evidence packet rows (cve, split, holdout, published, cna_source, description, ...)
  index/index_meta.json  counts, timing
Refuses a base layer whose base_meta.json lacks part_naming "first_row".
Usage: python teacher/store/build_index.py --store DIR --evidence DIR --refmap PATH"""
import argparse, glob, gzip, hashlib, json, os, re, time

import duckdb, orjson, pyarrow as pa, pyarrow.parquet as pq


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", required=True); ap.add_argument("--evidence", required=True); ap.add_argument("--refmap", required=True)
    a = ap.parse_args()
    with open(os.path.join(a.store, "base", "base_meta.json")) as f:
        if json.load(f).get("part_naming") != "first_row":
            raise SystemExit("base layer parts are not named by first document row (part_naming != first_row)")
    t0 = time.time()
    out = os.path.join(a.store, "index"); os.makedirs(out, exist_ok=True)
    with gzip.open(a.refmap, "rb") as f:
        refc = orjson.loads(f.read())
    cv, dv, sv = [], [], []
    for p in sorted(glob.glob(os.path.join(a.store, "base", "docs", "part-*.parquet"))):
        n = int(re.search(r"part-(\d+)", p).group(1))
        t = pq.read_table(p, columns=["doc_id", "kind", "url", "cves"])
        for r, (did, kind, url, cves) in enumerate(zip(*(t.column(c).to_pylist() for c in ("doc_id", "kind", "url", "cves")))):
            att = cves[:1] if kind == "bulk" else sorted(set(c.upper() for c in cves) | set(refc.get(url, ())))
            for c in att:
                cv.append(c); dv.append(did); sv.append(n + r)
    con = duckdb.connect()
    con.register("a", pa.table({"cve": cv, "doc_id": dv, "doc_seq": pa.array(sv, pa.int64())}))
    con.execute(f"COPY (SELECT * FROM a ORDER BY cve, doc_seq) TO '{os.path.join(out, 'attach.parquet')}' (FORMAT parquet, COMPRESSION zstd)")
    with gzip.open(os.path.join(a.evidence, "packets.jsonl.gz"), "rb") as f:
        rows = [orjson.loads(l) for l in f]
    for r in rows:
        r["doc_ids"] = r.get("doc_ids") or []
        r["cna_assessment"] = orjson.dumps(r.get("cna_assessment")).decode()
    pq.write_table(pa.Table.from_pylist(rows), os.path.join(out, "packets.parquet"), compression="zstd")
    st = con.execute("SELECT count(*), count(DISTINCT cve), count(DISTINCT doc_id), max(doc_seq) FROM a").fetchone()
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    meta = {"attach_rows": st[0], "attach_cves": st[1], "attach_docs": st[2], "max_doc_seq": st[3], "packets": len(rows),
            "refmap": a.refmap, "refmap_urls": len(refc), "seconds": round(time.time() - t0, 1), "script_sha256": own}
    with open(os.path.join(out, "index_meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
