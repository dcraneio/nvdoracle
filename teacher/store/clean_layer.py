"""Clean layer of the teacher evidence store (2026-10-11; one module 2026-10-25). Runs the cleaner
(teacher/clean_evidence.py as a library: attribution, length and usability rules) and stores its UNMASKED sections:
  OUT/sections/part-*.parquet  cve, doc_id, doc_seq, kind, stage, url, host, method, n_page_cves, fetch (json), thash, chars
  OUT/texts.parquet            thash, text (one row per distinct section text)
  OUT/clean_meta.json          counts, chars removed by rule, cleaner and boilerplate-model hashes, timing
  OUT/dropped_no_target_signal.jsonl.gz
Masking is a separate layer (mask_layer.py), so a masker change never re-runs this one.
Full corpus: the evidence docs line store (EVIDENCE/docs/, build_evidence.py); each job is one row group, read by its worker.
With --cves: only the documents attached to those CVEs, rebuilt from the base layer (seconds, for review sets).
Usage: python teacher/store/clean_layer.py --store DIR --evidence DIR --boiler PKL --refmap PATH --out DIR [--cves FILE] [--workers N]
Ctrl+C / SIGTERM stop the run cleanly (workers ignore SIGINT; the pool is terminated in finally; partial parts are removed)."""
import argparse, collections, gzip, json, os, pickle, shutil, time
from multiprocessing import get_context

import duckdb, orjson, pyarrow as pa

from harness.refs import linestore
from teacher import clean_evidence as ce
from teacher.store.storelib import thash, sha8, docs_for_cves, load_docs, parent_signals, worker_signals, write_parquet, sweep_tmp

OUT = None
SEC_SCHEMA = pa.schema([("cve", pa.string()), ("doc_id", pa.string()), ("doc_seq", pa.int64()), ("kind", pa.string()),
                        ("stage", pa.string()), ("url", pa.string()), ("host", pa.string()), ("method", pa.string()),
                        ("n_page_cves", pa.int32()), ("fetch", pa.string()), ("thash", pa.string()), ("chars", pa.int64())])


def init(out):
    global OUT
    worker_signals()
    OUT = out


def store_jobs(d):
    """(first doc_seq, part, row group, rows to skip) for every row group of a docs line store, in document order"""
    dr = linestore.drops(d)
    out, seq = [], 0
    for p, g, r0, n, _ in linestore.groups(d):
        skip = sorted(r for r in dr if r0 <= r < r0 + n) if dr else []
        out.append((seq, p, g, skip)); seq += n - len(skip)
    return out


def work(job):
    """(job no, row-group job or [(doc_seq, line)]) -> one sections part and one texts_raw part"""
    k, items = job
    if isinstance(items, tuple):  # a docs-store row group, read here
        seq0, p, g, skip = items
        rows_, lines = linestore.read_group(p, g)
        if skip:
            s = set(skip)
            lines = [l for r, l in zip(rows_, lines) if r not in s]
        items = [(seq0 + i, l) for i, l in enumerate(lines)]
    rows, texts, seen = [], [], set()
    cnt, rem, dropped, slow = collections.Counter(), collections.Counter(), [], []
    for seq, line in items:
        ce.G["log_dropped"] = []
        t0 = time.time()
        out, c, r = ce._doc_sections(line)
        dt = time.time() - t0
        if dt > 10:
            slow.append((seq, round(dt, 1), len(out)))
        cnt.update(c); rem.update(r); dropped += ce.G["log_dropped"]
        for s in out:
            h = thash(s["text"])
            if h not in seen:
                seen.add(h); texts.append((h, s["text"]))
            rows.append({"cve": s["cve"], "doc_id": s["doc_id"], "doc_seq": seq, "kind": s["kind"], "stage": s["stage"],
                         "url": s["url"], "host": s["host"], "method": s["method"], "n_page_cves": s["n_page_cves"],
                         "fetch": json.dumps(s.get("fetch")), "thash": h, "chars": len(s["text"])})
    name = f"part-{k:06d}.parquet"
    write_parquet(pa.Table.from_pylist(rows, schema=SEC_SCHEMA), os.path.join(OUT, "sections", name), compression="zstd")
    write_parquet(pa.table({"thash": [h for h, _ in texts], "text": pa.array([t for _, t in texts], pa.large_string())}),
                  os.path.join(OUT, "texts_raw", name), compression="zstd")
    return cnt, rem, dropped, slow


def main():
    parent_signals()
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", required=True); ap.add_argument("--evidence", required=True); ap.add_argument("--boiler", required=True)
    ap.add_argument("--refmap", required=True); ap.add_argument("--out", required=True); ap.add_argument("--cves")
    ap.add_argument("--workers", type=int, default=46)
    a = ap.parse_args()
    t0 = time.time()
    for d in ("sections", "texts_raw"):
        os.makedirs(os.path.join(a.out, d), exist_ok=True)
    want = sorted(set(open(a.cves).read().split())) if a.cves else None
    with gzip.open(a.refmap, "rb") as f:
        ce.G["refc"] = orjson.loads(f.read())
    with open(a.boiler, "rb") as f:
        b = pickle.load(f)
    ce.G["host"], ce.G["cross"], ce.G["want"] = b["host_furniture"], b["cross_site"], (set(want) if want else None)
    ce.G["desc"] = {}
    with gzip.open(os.path.join(a.evidence, "packets.jsonl.gz"), "rb") as f:
        for l in f:
            p = orjson.loads(l)
            if want is None or p["cve"] in ce.G["want"]:
                ce.G["desc"][p["cve"]] = ce.desc_terms(p["description"])
    print(f"setup {time.time()-t0:.0f}s", flush=True)
    if want:
        ds = docs_for_cves(a.store, want)
        docs = load_docs(a.store, [d for d, _ in ds])
        items = [(seq, json.dumps(docs[d])) for d, seq in ds]
        jobs = [(k, items[j:j + 20]) for k, j in enumerate(range(0, len(items), 20))]
        print(f"{len(items)} documents rebuilt from the store {time.time()-t0:.0f}s", flush=True)
    else:
        jobs = list(enumerate(store_jobs(os.path.join(a.evidence, "docs"))))
    tot, rem = collections.Counter(), collections.Counter()
    dl = gzip.open(os.path.join(a.out, "dropped_no_target_signal.jsonl.gz"), "wt", encoding="utf-8")
    pool = get_context("fork").Pool(a.workers, initializer=init, initargs=(a.out,))
    n = 0
    try:
        for cnt, r, dropped, slow in pool.imap_unordered(work, jobs, chunksize=1):
            tot.update(cnt); rem.update(r); n += 1
            for d in dropped:
                dl.write(json.dumps(d, ensure_ascii=False) + "\n")
            for s in slow:
                print("slow document", s, flush=True)
            if n % 500 == 0:
                print(f"{n} jobs {tot['docs_reference']} reference docs {time.time()-t0:.0f}s", flush=True)
    finally:
        pool.terminate(); pool.join(); dl.close()
        sweep_tmp(os.path.join(a.out, "sections"), os.path.join(a.out, "texts_raw"))
    t1 = time.time()
    con = duckdb.connect(); con.execute(f"SET threads={a.workers}; SET preserve_insertion_order=false")
    raw = os.path.join(a.out, "texts_raw", "*.parquet")
    con.execute(f"COPY (SELECT thash, any_value(text) AS text FROM read_parquet('{raw}') GROUP BY thash) "
                f"TO '{os.path.join(a.out, 'texts.parquet')}' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 20000)")
    shutil.rmtree(os.path.join(a.out, "texts_raw"))
    ns, nt, tc = con.execute(f"SELECT (SELECT count(*) FROM read_parquet('{a.out}/sections/*.parquet')), count(*), sum(length(text)) "
                             f"FROM read_parquet('{a.out}/texts.parquet')").fetchone()
    meta = {"cleaner_sha256_8": sha8(ce.__file__), "boiler": a.boiler, "boiler_sha256_8": sha8(a.boiler), "refmap": a.refmap,
            "restricted_to": a.cves, "restricted_n": len(want) if want else None, "sections": ns, "distinct_texts": nt,
            "distinct_text_chars": tc, "counts": dict(sorted(tot.items())),
            "chars_removed_by_rule": dict(sorted(rem.items(), key=lambda kv: -kv[1])),
            "clean_s": round(t1 - t0, 1), "dedupe_s": round(time.time() - t1, 1), "workers": a.workers,
            "script_sha256_8": sha8(os.path.abspath(__file__))}
    with open(os.path.join(a.out, "clean_meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps({k: meta[k] for k in ("sections", "distinct_texts", "distinct_text_chars", "clean_s", "dedupe_s")}))


if __name__ == "__main__":
    main()
