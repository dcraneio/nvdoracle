"""Shared helpers for the teacher evidence store (2026-10-11)."""
import hashlib, json, os, signal
import duckdb


def _terminate(signum, frame):
    raise KeyboardInterrupt


def parent_signals():
    """Ctrl+C and SIGTERM both stop a run cleanly (the caller's finally tears the pool down). SIGINT is reset to Python's
    default because a job started in the background from a non-interactive shell inherits it ignored."""
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, _terminate)


def worker_signals():
    """pool workers: ignore Ctrl+C (the parent handles it) and die on the SIGTERM pool.terminate() sends"""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)


def sweep_tmp(*dirs):
    """remove parts a worker was writing when the run was stopped"""
    for d in dirs:
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.endswith(".tmp"):
                    os.remove(os.path.join(d, f))


def write_parquet(table, path, **kw):
    """write to a temporary name and rename, so an interrupted run never leaves a truncated part behind"""
    import pyarrow.parquet as pq
    pq.write_table(table, path + ".tmp", **kw)
    os.replace(path + ".tmp", path)


def thash(text):
    """Key for a section or description text in the clean and mask layers."""
    return hashlib.blake2b(text.encode(), digest_size=16).hexdigest()


def sha8(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:8]


def docs_for_cves(store, cves, threads=24):
    """doc_ids (with doc_seq) attached to any of the CVEs, from the index."""
    con = duckdb.connect(); con.execute(f"SET threads={threads}")
    con.execute("CREATE TABLE w(cve VARCHAR)"); con.executemany("INSERT INTO w VALUES (?)", [(c,) for c in cves])
    return con.execute(f"SELECT DISTINCT doc_id, doc_seq FROM read_parquet('{store}/index/attach.parquet') SEMI JOIN w USING (cve) "
                       f"ORDER BY doc_seq").fetchall()


def load_docs(store, doc_ids, threads=24):
    """Rebuild evidence documents (as the dicts in evidence docs.jsonl.gz) from the base layer, byte-exact text."""
    con = duckdb.connect(); con.execute(f"SET threads={threads}")
    con.execute("CREATE TABLE w(doc_id VARCHAR)"); con.executemany("INSERT INTO w VALUES (?)", [(d,) for d in doc_ids])
    B = os.path.join(store, "base")
    con.execute(f"CREATE TABLE rf AS SELECT r.* FROM read_parquet('{B}/doc_blocks/*.parquet') r SEMI JOIN w USING (doc_id)")
    con.execute(f"CREATE TABLE bf AS SELECT bhash, text FROM read_parquet('{B}/blocks.parquet') SEMI JOIN (SELECT DISTINCT bhash FROM rf) USING (bhash)")
    bt = dict(con.execute("SELECT bhash, text FROM bf").fetchall())
    parts = {}
    for did, h, gap in con.execute('SELECT doc_id, bhash, gap FROM rf ORDER BY doc_id, seq').fetchall():
        parts.setdefault(did, []).append(gap + (bt[h] if h else ""))
    q = con.execute(f"SELECT d.* FROM read_parquet('{B}/docs/*.parquet', union_by_name=true) d SEMI JOIN w USING (doc_id)")
    cols = [c[0] for c in q.description]
    out = {}
    for r in (dict(zip(cols, row)) for row in q.fetchall()):  # plain rows: missing values stay None (pandas would make NaN)
        f = {"store": r["fetch_store"], "utc": r["fetch_utc"], "raw_sha256": r["raw_sha256"]}
        if r["kind"] != "bulk":
            f.update(snapshot_ts=r["snapshot_ts"], index_matches=r["index_matches"])
        x = {"doc_id": r["doc_id"], "kind": r["kind"], "stage": r["stage"], "url": r["url"], "host": r["host"],
             "cves": list(r["cves"]), "fetch": f, "text": "".join(parts.get(r["doc_id"], []))}
        if r["extra"]:
            x.update(json.loads(r["extra"]))
        out[r["doc_id"]] = x
    return out
