"""Base layer of the teacher evidence store (proposed 2026-10-11; rewritten
2026-10-25). From the evidence docs writes Parquet:
  docs/        one row per document: doc_id, kind, stage, url, host, cves, fetch fields, n_chars, text_hash, n_blocks, extra(json)
  doc_blocks/  one row per block occurrence: doc_id, seq, start, end, bhash, gap (text between the previous block's end and this
               block's start; the doc's trailing text goes in a final row with bhash=0, start=end=len)
  blocks.parquet  one row per unique block: bhash, n_chars, text
  base_meta.json  counts, timings, the splitter's fingerprint
Blocks: paragraphs at blank lines, further split at diff file/hunk markers (Index: | @@ -N | diff --git), edges stripped of
whitespace. bhash = signed 8-byte blake2b of the exact block text. Offsets are characters into the original document text, so
quote offsets cited against the store are offsets into the source document. Exact reconstruction:
text == "".join(gap + block_text for rows in seq order).
The split and the hashes run in Rust (teacher/store/rust/blocksplit: Splitter.split(t) -> starts, ends, block hashes, h8(t));
its character tables (str.isspace, isalnum or "_", isdecimal) are read off this interpreter by the parent and handed to the
workers. Parts are named by their first document row (part-<row:09d>), which build_index.py reads as doc_seq.
Input: a docs line store (build_evidence.py OUT/docs/: each job is one row group, read by its worker) or a docs JSONL file
(.jsonl.gz / .jsonl.zst, batches cut at --batch documents or --batch-bytes of input).
Usage: python teacher/store/build_base.py --docs PATH --out DIR [--workers N] [--batch N] [--batch-bytes N]
Ctrl+C / SIGTERM stop the run cleanly (workers ignore SIGINT; the pool is terminated in finally; partial parts are removed)."""
import argparse, hashlib, json, os, shutil, subprocess, threading, time, unicodedata
from multiprocessing import get_context

import blocksplit
import duckdb, orjson, pyarrow as pa

from harness.refs import gzpipe, linestore
from teacher.store.storelib import parent_signals, worker_signals, write_parquet, sweep_tmp

CORE = ("doc_id", "kind", "stage", "url", "host", "cves", "fetch", "text")
DOC_COLS = ("doc_id", "kind", "stage", "url", "host", "cves", "fetch_store", "fetch_utc", "raw_sha256", "snapshot_ts",
            "index_matches", "n_chars", "text_hash", "n_blocks", "extra")
BLOCK_ROWS = pa.schema([("doc_id", pa.string()), ("seq", pa.int32()), ("start", pa.int64()), ("end", pa.int64()),
                        ("bhash", pa.int64()), ("gap", pa.string())])
BLOCKS = pa.schema([("bhash", pa.int64()), ("n_chars", pa.int64()), ("text", pa.large_string())])
OUT = SPL = None


def _ranges(pred):
    out, lo = [], None
    for c in range(0x110000):
        if pred(chr(c)):
            if lo is None:
                lo = c
        elif lo is not None:
            out.append((lo, c - 1)); lo = None
    if lo is not None:
        out.append((lo, 0x10FFFF))
    return out


def tables():
    """(space, word, digit) code point ranges: str.isspace (str.strip), str.isalnum or "_" (re \\b), str.isdecimal (re \\d)"""
    return _ranges(str.isspace), _ranges(lambda ch: ch.isalnum() or ch == "_"), _ranges(str.isdecimal)


def fingerprint():
    """sha256[:16] of the blocksplit extension binary, plus the Unicode database version the tables come from"""
    import glob
    so = sorted(glob.glob(os.path.join(os.path.dirname(blocksplit.__file__), "blocksplit*.so")))[0]
    with open(so, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16] + "-ucd" + unicodedata.unidata_version


def init(out, tabs):
    global OUT, SPL
    worker_signals()
    OUT, SPL = out, blocksplit.Splitter(*tabs)


def work(arg):
    """(first document row, lines) -> one docs, doc_blocks and blocks_raw part"""
    n, lines = arg
    D = {k: [] for k in DOC_COLS}
    R = {k: [] for k in BLOCK_ROWS.names}
    B, seen = {k: [] for k in BLOCKS.names}, set()
    for line in lines:
        x = orjson.loads(line)
        t = x.get("text") or ""
        f = x.get("fetch") or {}
        did = x["doc_id"]
        ss, ee, hh, th = SPL.split(t)
        nb, L, prevs = len(ss), len(t), [0] + ee
        R["doc_id"].extend([did] * (nb + 1)); R["seq"].extend(range(nb + 1))
        R["start"].extend(ss); R["start"].append(L); R["end"].extend(ee); R["end"].append(L)
        R["bhash"].extend(hh); R["bhash"].append(0)
        R["gap"].extend([t[p:s] for p, s in zip(prevs, ss)]); R["gap"].append(t[prevs[-1]:])
        for h, s, e in zip(hh, ss, ee):
            if h not in seen:
                seen.add(h); B["bhash"].append(h); B["n_chars"].append(e - s); B["text"].append(t[s:e])
        for k in ("doc_id", "kind", "stage", "url", "host"):
            D[k].append(x.get(k))
        D["cves"].append(x.get("cves") or ([x["cve"]] if x.get("cve") else []))
        D["fetch_store"].append(f.get("store")); D["fetch_utc"].append(f.get("utc")); D["raw_sha256"].append(f.get("raw_sha256"))
        D["snapshot_ts"].append(f.get("snapshot_ts")); D["index_matches"].append(f.get("index_matches"))
        D["n_chars"].append(L); D["text_hash"].append(th); D["n_blocks"].append(nb)
        ex = {k: v for k, v in x.items() if k not in CORE}
        D["extra"].append(orjson.dumps(ex).decode() if ex else None)
    name = f"part-{n:09d}.parquet"
    write_parquet(pa.table(D), os.path.join(OUT, "docs", name), compression="zstd")
    write_parquet(pa.table(R, schema=BLOCK_ROWS), os.path.join(OUT, "doc_blocks", name), compression="zstd")
    write_parquet(pa.table(B, schema=BLOCKS), os.path.join(OUT, "blocks_raw", name), compression="zstd")
    return len(lines), len(R["doc_id"]), len(B["bhash"])


def store_jobs(d):
    """(first doc_seq, part, row group, rows to skip) for every row group of a docs line store, in document order"""
    dr = linestore.drops(d)
    out, seq = [], 0
    for p, g, r0, n, _ in linestore.groups(d):
        skip = sorted(r for r in dr if r0 <= r < r0 + n) if dr else []
        out.append((seq, p, g, skip)); seq += n - len(skip)
    return out


def work_store(job):
    """one docs row group, read here -> work((first doc_seq, lines))"""
    seq, p, g, skip = job
    rows, lines = linestore.read_group(p, g)
    if skip:
        s = set(skip)
        lines = [l for r, l in zip(rows, lines) if r not in s]
    return work((seq, lines))


STOP = threading.Event()


def batches(path, n, cap, window):
    """(first row, lines) batches of <= n lines and <= cap bytes from a JSONL file; at most `window` handed out unfinished"""
    p = subprocess.Popen(gzpipe.read_cmd(path), stdout=subprocess.PIPE, bufsize=1 << 24)
    buf, size, start, row = [], 0, 0, 0
    try:
        for line in p.stdout:
            buf.append(line); size += len(line); row += 1
            if len(buf) == n or size >= cap:
                while not window.acquire(timeout=0.2):
                    if STOP.is_set():
                        return
                yield start, buf
                buf, size, start = [], 0, row
        if buf and not STOP.is_set():
            window.acquire()
            yield start, buf
    finally:
        p.kill(); p.wait()


def main():
    parent_signals()
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 24); ap.add_argument("--batch", type=int, default=5000)
    ap.add_argument("--batch-bytes", type=int, default=64 << 20)
    a = ap.parse_args()
    for d in ("docs", "doc_blocks", "blocks_raw"):
        os.makedirs(os.path.join(a.out, d), exist_ok=True)
    t0 = time.time(); nd = nr = nb = 0
    win = None
    pool = get_context("fork").Pool(a.workers, initializer=init, initargs=(a.out, tables()))
    try:
        if os.path.isdir(a.docs):
            it = pool.imap_unordered(work_store, store_jobs(a.docs), chunksize=1)
        else:
            win = threading.BoundedSemaphore(4 * a.workers)
            it = pool.imap_unordered(work, batches(a.docs, a.batch, a.batch_bytes, win), chunksize=1)
        for d, r, b in it:
            if win:
                win.release()
            nd += d; nr += r; nb += b
            if nd % 100000 < a.batch:
                print(f"{nd} docs {time.time()-t0:.0f}s", flush=True)
    finally:
        STOP.set(); pool.terminate(); pool.join()
        sweep_tmp(*(os.path.join(a.out, d) for d in ("docs", "doc_blocks", "blocks_raw")))
    t1 = time.time()
    con = duckdb.connect()
    con.execute(f"SET threads={a.workers}; SET memory_limit='120GB'; SET preserve_insertion_order=false; "
                f"SET temp_directory='{os.path.join(a.out, 'duck_tmp')}'")
    raw = os.path.join(a.out, "blocks_raw", "*.parquet")
    coll = con.execute(f"SELECT count(*) FROM (SELECT bhash FROM read_parquet('{raw}') GROUP BY bhash "
                       f"HAVING count(DISTINCT n_chars) > 1 OR count(DISTINCT md5(text)) > 1)").fetchone()[0]
    con.execute(f"COPY (SELECT bhash, any_value(n_chars) AS n_chars, any_value(text) AS text FROM read_parquet('{raw}') "
                f"GROUP BY bhash ORDER BY bhash) TO '{os.path.join(a.out, 'blocks.parquet')}' "
                f"(FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 100000)")
    ub, uc = con.execute(f"SELECT count(*), sum(n_chars) FROM read_parquet('{os.path.join(a.out, 'blocks.parquet')}')").fetchone()
    shutil.rmtree(os.path.join(a.out, "blocks_raw")); shutil.rmtree(os.path.join(a.out, "duck_tmp"), ignore_errors=True)
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    meta = {"source": os.path.abspath(a.docs), "docs": nd, "doc_block_rows": nr, "unique_blocks": ub, "unique_block_chars": uc,
            "hash_collisions": coll, "read_s": round(t1 - t0, 1), "dedupe_s": round(time.time() - t1, 1),
            "workers": a.workers, "batch": a.batch, "batch_bytes": a.batch_bytes, "part_naming": "first_row",
            "blocksplit": fingerprint(), "built_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "script_sha256": own}
    with open(os.path.join(a.out, "base_meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
