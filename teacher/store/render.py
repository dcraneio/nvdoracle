"""Render layer of the teacher evidence store (2026-10-12): joins a clean layer with the mask cache into
the view, as Parquet, in the exact packet assembly of clean_evidence.assemble_shard (sections ordered by method rank, masked
length, document position; identical masked texts kept once per packet):
  OUT/packets_view.parquet   pidx (packet order of evidence packets.jsonl.gz), cve, split, holdout, published, cna_source,
                             description (masked), n_sections, chars
  OUT/sections_view.parquet  pidx, cve, rank, doc_id, doc_seq, kind, stage, url, host, method, n_page_cves, fetch (json),
                             text (masked), text_sha256, chars, masked (json); sorted by pidx, rank
The mask cache folder is CACHE/<teacher/masker.py key()>.
Usage: python teacher/store/render.py --clean DIR --store DIR --cache DIR --out DIR [--threads N]"""
import argparse, json, os, time

import duckdb

from teacher import masker
from teacher.store.storelib import thash, sha8

ORDER = {"shared_unseparated": 5, "single_listtrim": 0, "shared_attributed_listtrim": 4, "shared_unseparated_listtrim": 5, "single": 0,
         "multi": 1, "multi_writeup": 1, "table_row": 2, "shared": 3, "shared_writeup": 3, "shared_attributed": 4}  # clean_evidence.ORDER


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", required=True); ap.add_argument("--store", required=True)
    ap.add_argument("--cache", required=True); ap.add_argument("--out", required=True); ap.add_argument("--threads", type=int, default=46)
    a = ap.parse_args(); t0 = time.time(); os.makedirs(a.out, exist_ok=True)
    mk = masker.key()
    mc = os.path.join(a.cache, mk, "part-*.parquet")
    con = duckdb.connect()
    con.execute(f"SET threads={a.threads}; SET memory_limit='150GB'; SET temp_directory='{os.path.join(a.out, '.duck_tmp')}'")
    with open(os.path.join(a.clean, "clean_meta.json")) as f:
        cm = json.load(f)
    want = f"WHERE cve IN (SELECT * FROM read_csv('{cm['restricted_to']}', header=false, columns={{'cve': 'VARCHAR'}}))" if cm.get("restricted_to") else ""
    con.execute(f"""CREATE TABLE pk AS SELECT file_row_number AS pidx, cve, split, holdout, published, cna_source, description
                    FROM read_parquet('{a.store}/index/packets.parquet', file_row_number=true) {want}""")
    con.create_function("thash", thash, ["VARCHAR"], "VARCHAR")
    con.execute("ALTER TABLE pk ADD COLUMN dh VARCHAR; UPDATE pk SET dh = thash(description)")
    case = "CASE method " + " ".join(f"WHEN '{k}' THEN {v}" for k, v in ORDER.items()) + " ELSE 9 END"
    con.execute(f"""CREATE TABLE sv AS
        WITH s AS (SELECT s.*, m.text, m.text_sha256, m.chars AS mchars, m.masked, pk.pidx, {case} AS ord
                   FROM read_parquet('{a.clean}/sections/*.parquet') s JOIN pk USING (cve) JOIN read_parquet('{mc}') m USING (thash)),
             d AS (SELECT *, row_number() OVER (PARTITION BY cve, text_sha256 ORDER BY ord, mchars, doc_seq) AS dup FROM s)
        SELECT pidx, cve, row_number() OVER (PARTITION BY cve ORDER BY ord, mchars, doc_seq) AS rank, doc_id, doc_seq, kind, stage,
               url, host, method, n_page_cves, "fetch", text, text_sha256, mchars AS chars, masked
        FROM d WHERE dup = 1""")
    dupes = con.execute(f"SELECT count(*) FROM read_parquet('{a.clean}/sections/*.parquet') s JOIN pk USING (cve)").fetchone()[0] - \
        con.execute("SELECT count(*) FROM sv").fetchone()[0]
    con.execute(f"COPY (SELECT * FROM sv ORDER BY pidx, rank) TO '{a.out}/sections_view.parquet' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 20000)")
    con.execute(f"""COPY (SELECT pk.pidx, pk.cve, pk.split, pk.holdout, pk.published, pk.cna_source, m.text AS description,
                         coalesce(x.n, 0) AS n_sections, m.chars + coalesce(x.c, 0) AS chars
                         FROM pk JOIN read_parquet('{mc}') m ON m.thash = pk.dh
                         LEFT JOIN (SELECT pidx, count(*) n, sum(chars) c FROM sv GROUP BY pidx) x USING (pidx) ORDER BY pk.pidx)
                    TO '{a.out}/packets_view.parquet' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 20000)""")
    n = con.execute(f"SELECT count(*), sum(n_sections), sum(chars) FROM read_parquet('{a.out}/packets_view.parquet')").fetchone()
    meta = {"clean": a.clean, "masker": "teacher/masker.py", "masker_key": mk, "cleaner_sha256_8": cm.get("cleaner_sha256_8"),
            "packets": n[0], "sections": n[1], "chars": n[2], "sections_duplicate_in_packet": dupes,
            "seconds": round(time.time() - t0, 1), "script_sha256_8": sha8(os.path.abspath(__file__))}
    with open(os.path.join(a.out, "render_meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta))


if __name__ == "__main__":
    main()
