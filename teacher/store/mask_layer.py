"""Mask layer of the teacher evidence store (2026-10-12; one module 2026-10-25). Masks every distinct
section text of a clean layer and every packet description with the production masker (teacher/masker.py) and caches the
result per text, so a re-render or a second clean layer only masks texts not seen before:
  CACHE/<masker key>/part-*.parquet          thash, text (masked), text_sha256, chars, masked (counts, json)
  CACHE/<masker key>/mask_meta-<unix>.json   counts, phase timings (phase_s), the masker key
  CACHE/<masker key>/mask_groups-<unix>.json per row-group timings
The masker key (teacher/masker.py key()) changes whenever anything that decides the masked output changes, so a cache folder
never mixes two maskers. Order of work: the kernel is built here (its character tables are inherited by the workers), the
worker pool is forked while this process is small, then DuckDB writes the to-do texts (cache misses, unsorted) for the workers
to read by row group.
Usage: python teacher/store/mask_layer.py --clean DIR --store DIR --cache DIR [--workers N]
Ctrl+C / SIGTERM stop the run cleanly (workers ignore SIGINT; the pool is terminated in finally; partial parts are removed)."""
import argparse, hashlib, json, os, time
from multiprocessing import get_context

import duckdb, pyarrow as pa, pyarrow.parquet as pq

from teacher import masker
from teacher.store.storelib import thash, sha8, parent_signals, worker_signals, write_parquet, sweep_tmp

TODO = OUT = None
SCHEMA = pa.schema([("thash", pa.string()), ("text", pa.large_string()), ("text_sha256", pa.string()), ("chars", pa.int64()),
                    ("masked", pa.string())])


def init(todo, out):
    global TODO, OUT
    worker_signals()
    TODO, OUT = todo, out


def work(rg):
    r0 = time.time()
    t = pq.ParquetFile(TODO).read_row_group(rg)
    r1 = time.time(); nch = 0
    rows = {k: [] for k in SCHEMA.names}
    for h, x in zip(t.column("thash").to_pylist(), t.column("text").to_pylist()):
        nch += len(x)
        mt, mc = masker.mask(x)
        rows["thash"].append(h); rows["text"].append(mt); rows["text_sha256"].append(hashlib.sha256(mt.encode()).hexdigest())
        rows["chars"].append(len(mt)); rows["masked"].append(json.dumps(mc))
    r2 = time.time()
    write_parquet(pa.table(rows, schema=SCHEMA), os.path.join(OUT, f"part-{int(time.time()*1e3)}-{rg:06d}.parquet"), compression="zstd")
    return len(rows["thash"]), (rg, len(rows["thash"]), nch, round(r1 - r0, 3), round(r2 - r1, 3), round(time.time() - r2, 3), round(time.time(), 2))


def main():
    parent_signals()
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", required=True); ap.add_argument("--store", required=True); ap.add_argument("--cache", required=True)
    ap.add_argument("--workers", type=int, default=46)
    a = ap.parse_args(); t0 = time.time()
    PH, tp = {}, [time.time()]

    def ph(n):
        now = time.time(); PH[n] = round(now - tp[0], 2); tp[0] = now
    mk = masker.key()
    out = os.path.join(a.cache, mk); os.makedirs(out, exist_ok=True)
    todo = os.path.join(a.cache, f".todo-{mk}.parquet")
    masker.kernel()  # a broken masker fails here, before any worker starts; workers inherit the built kernel
    pool = get_context("fork").Pool(a.workers, initializer=init, initargs=(todo, out))
    ph("masker_and_pool")
    done, G = 0, []
    con = duckdb.connect()
    try:
        con.execute(f"SET threads={a.workers}; SET preserve_insertion_order=false; SET memory_limit='120GB'")
        with open(os.path.join(a.clean, "clean_meta.json")) as f:
            cm = json.load(f)
        want = f"WHERE cve IN (SELECT * FROM read_csv('{cm['restricted_to']}', header=false, columns={{'cve': 'VARCHAR'}}))" if cm.get("restricted_to") else ""
        d = con.execute(f"SELECT DISTINCT description FROM read_parquet('{a.store}/index/packets.parquet') {want}").fetchall()
        con.register("descs", pa.table({"thash": [thash(x) for (x,) in d], "text": pa.array([x for (x,) in d], pa.large_string())}))
        have = os.path.join(out, "part-*.parquet")
        cached = f"(SELECT thash FROM read_parquet('{have}'))" if any(f.startswith("part-") for f in os.listdir(out)) else "(SELECT NULL::VARCHAR AS thash WHERE false)"
        con.execute(f"""COPY (SELECT thash, any_value(text) AS text FROM (SELECT thash, text FROM read_parquet('{a.clean}/texts.parquet')
                     UNION ALL SELECT thash, text FROM descs) WHERE thash NOT IN {cached} GROUP BY thash)
                     TO '{todo}' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 1000)""")
        pf = pq.ParquetFile(todo); n_todo, n_rg = pf.metadata.num_rows, pf.num_row_groups
        print(f"to mask: {n_todo} texts in {n_rg} groups ({time.time()-t0:.0f}s)", flush=True); ph("descriptions_and_todo")
        for n, g in pool.imap_unordered(work, range(n_rg), chunksize=1):
            done += n; G.append(g)
        ph("per_text_pass")
    finally:
        pool.terminate(); pool.join()
        sweep_tmp(out)
        if os.path.exists(todo):
            os.remove(todo)
    tot = con.execute(f"SELECT count(*), count(DISTINCT thash) FROM read_parquet('{have}')").fetchone()
    ph("cache_count")
    stamp = int(time.time())
    meta = {"masker": os.path.relpath(masker.__file__, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
            "masker_key": mk, "clean": a.clean, "masked_now": done, "cache_rows": tot[0], "cache_distinct": tot[1],
            "seconds": round(time.time() - t0, 1), "phase_s": PH, "workers": a.workers, "script_sha256_8": sha8(os.path.abspath(__file__))}
    with open(os.path.join(out, f"mask_meta-{stamp}.json"), "w") as f:
        json.dump(meta, f, indent=1)
    with open(os.path.join(out, f"mask_groups-{stamp}.json"), "w") as f:
        json.dump({"columns": ["row_group", "texts", "chars", "read_s", "mask_s", "write_s", "done_unix"], "groups": G}, f)
    print(json.dumps(meta))


if __name__ == "__main__":
    main()
