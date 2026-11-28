"""Tools over a rendered view in the store (2026-10-12). Packets are rebuilt from the Parquet tables in
parallel, as the exact JSON lines clean_evidence.py writes, so nothing reads or writes gzip unless an export is asked for.
  python teacher/store/view_tools.py export    VIEW_DIR             -> VIEW_DIR/packets_view.jsonl.gz (hand-off file for a teacher run)
  python teacher/store/view_tools.py audit     VIEW_DIR NVD_STAGE2  -> VIEW_DIR/leak_audit.json   (leak_audit.audit_packet, unchanged)
  python teacher/store/view_tools.py inventory VIEW_DIR             -> VIEW_DIR/inventory.json    (same report as clean_inventory.py)
  python teacher/store/view_tools.py compare   VIEW_DIR OLD_PACKETS_JSONL_GZ  -> line-by-line identity check against an older view
  python teacher/store/view_tools.py dump      VIEW_DIR OUT_DIR CVE_LIST      -> OUT_DIR/<CVE>.txt, readable (format of dump_view.py)"""
import collections, gzip, hashlib, json, os, signal, subprocess, sys, time, zlib
from multiprocessing import get_context
import duckdb

from teacher import leak_audit as la
from teacher.store.storelib import parent_signals, worker_signals
V = None
BUDGETS = (8000, 16000, 32000, 64000, 128000, 256000, 512000)


def init(v):
    global V
    V = v
    worker_signals()


def lines(lo, hi, only=None):
    """packet JSON lines for pidx in [lo, hi) (or only those in the list only), in packet order"""
    con = duckdb.connect(); con.execute("SET threads=1")
    where = f"pidx >= {lo} AND pidx < {hi}" + (" AND pidx IN (SELECT unnest(?))" if only is not None else "")
    arg = [list(only)] if only is not None else []
    pk = con.execute(f"SELECT pidx, cve, split, holdout, published, cna_source, description, chars FROM read_parquet('{V}/packets_view.parquet') "
                     f"WHERE {where} ORDER BY pidx", arg).fetchall()
    secs = collections.defaultdict(list)
    for r in con.execute(f"SELECT pidx, cve, doc_id, kind, stage, url, host, method, n_page_cves, \"fetch\", text, text_sha256, chars, masked "
                         f"FROM read_parquet('{V}/sections_view.parquet') WHERE {where} ORDER BY pidx, rank", arg).fetchall():
        secs[r[0]].append({"cve": r[1], "doc_id": r[2], "kind": r[3], "stage": r[4], "url": r[5], "host": r[6], "method": r[7],
                           "n_page_cves": int(r[8]), "fetch": json.loads(r[9]), "text": r[10], "text_sha256": r[11], "chars": int(r[12]),
                           "masked": json.loads(r[13])})
    for pidx, cve, split, holdout, pub, cna, desc, chars in pk:
        yield json.dumps({"cve": cve, "split": split, "holdout": bool(holdout), "published": pub, "cna_source": cna, "description": desc,
                          "sections": secs.get(pidx, []), "chars": int(chars)}, ensure_ascii=False)


def ranges(v, step=1000):
    n = duckdb.sql(f"SELECT max(pidx) + 1 FROM read_parquet('{v}/packets_view.parquet')").fetchone()[0]
    return [(i, min(i + step, n)) for i in range(0, n, step)]


def w_export(r):
    lo, hi = r
    path = os.path.join(V, f".exp-{lo:09d}.gz")
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=4) as o:
        for l in lines(lo, hi):
            o.write(l + "\n")
    return lo, path


def w_digest(r):
    return r[0], [hashlib.sha1(l.encode()).digest() for l in lines(*r)]


def w_audit(r):
    c, by, ex = collections.Counter(), collections.defaultdict(collections.Counter), collections.defaultdict(list)
    for l in lines(*r):
        sp, lab, hits, e = la.audit_packet(l)
        c["packets"] += 1; c["packets_nvd_labeled"] += lab; by[sp]["packets"] += 1
        for h in hits:
            c[h] += 1; by[sp][h] += 1
        for k, v in e.items():
            ex[k].extend(v)
    return r[0], c, by, ex


def pool_map(v, fn, rs, workers=46):
    pool = get_context("fork").Pool(workers, initializer=init, initargs=(v,))
    try:
        yield from pool.imap(fn, rs, chunksize=1)
    finally:
        pool.terminate(); pool.join()


def main():
    parent_signals()
    cmd, v = sys.argv[1], sys.argv[2]
    t0 = time.time()
    if cmd == "export":
        out = os.path.join(v, "packets_view.jsonl.gz")
        with open(out + ".tmp", "wb") as o:
            for lo, path in pool_map(v, w_export, ranges(v)):
                with open(path, "rb") as p:
                    while True:
                        b = p.read(1 << 24)
                        if not b:
                            break
                        o.write(b)
                os.remove(path)
        os.replace(out + ".tmp", out); print(json.dumps({"export": out, "seconds": round(time.time() - t0, 1)}))
    elif cmd == "compare":
        old = subprocess.Popen(["pigz", "-dc", sys.argv[3]], stdout=subprocess.PIPE, bufsize=1 << 24)
        n = same = 0; first_diff = None
        try:
            for lo, ds in pool_map(v, w_digest, ranges(v)):
                for d in ds:
                    ol = old.stdout.readline()
                    n += 1
                    if hashlib.sha1(ol.rstrip(b"\n")).digest() == d:
                        same += 1
                    elif first_diff is None:
                        first_diff = n
            extra = len(old.stdout.read(1 << 20)) > 0
        finally:
            old.kill(); old.wait()
        rep = {"lines": n, "identical": same, "first_diff_line": first_diff, "old_has_more_lines": extra, "seconds": round(time.time() - t0, 1)}
        json.dump(rep, open(os.path.join(v, "compare.json"), "w"), indent=1); print(json.dumps(rep))
    elif cmd == "audit":
        with gzip.open(sys.argv[3], "rt") as f:
            for l in f:
                x = json.loads(l)
                p = [q["vector"] for q in x["nvd_v31"] if q.get("type") == "Primary"] or [q["vector"] for q in x["nvd_v31"]]
                if p:
                    la.NV[x["cve"]] = p[0]
        c, by, ex = collections.Counter(), collections.defaultdict(collections.Counter), collections.defaultdict(list)
        for _, c1, by1, ex1 in pool_map(v, w_audit, ranges(v)):
            c.update(c1)
            for k, x in by1.items():
                by[k].update(x)
            for k, x in ex1.items():
                if len(ex[k]) < 200:
                    ex[k].extend(x)
        rep = {"counts": dict(c), "by_split": {k: dict(x) for k, x in by.items()}, "samples": {k: x[:200] for k, x in ex.items()},
               "seconds": round(time.time() - t0, 1)}
        json.dump(rep, open(os.path.join(v, "leak_audit.json"), "w"), indent=1); print(json.dumps(rep["counts"]))
    elif cmd == "dump":
        out, want = sys.argv[3], set(open(sys.argv[4]).read().split())
        os.makedirs(out, exist_ok=True)
        con = duckdb.connect()
        pids = sorted(p for (p,) in con.execute(f"SELECT pidx FROM read_parquet('{v}/packets_view.parquet') WHERE cve IN (SELECT unnest(?))", [sorted(want)]).fetchall())
        global V
        V = v
        n = 0
        for l in (lines(pids[0], pids[-1] + 1, pids) if pids else []):
                pk = json.loads(l); n += 1
                with open(os.path.join(out, pk["cve"] + ".txt"), "w", encoding="utf-8") as f:
                    f.write(f"{pk['cve']}  split={pk['split']}  published={pk['published']}  cna={pk['cna_source']}  sections={len(pk['sections'])}  chars={pk['chars']}\n\n")
                    f.write("=== DESCRIPTION ===\n" + pk["description"] + "\n")
                    for s_ in pk["sections"]:
                        f.write(f"\n=== [{s_['doc_id']}] {s_['kind']}/{s_['stage']}  method={s_['method']}  cves_on_page={s_['n_page_cves']}  "
                                f"chars={s_['chars']}  {s_.get('url') or ''}\n{s_['text']}\n")
        print(json.dumps({"dumped": n, "out": out, "seconds": round(time.time() - t0, 1)}))
    elif cmd == "inventory":
        con = duckdb.connect()
        rep = {"sections_by_method": dict(con.execute(f"""SELECT CASE WHEN kind='reference' THEN method ELSE 'bulk_' || stage END m, count(*) n
                  FROM read_parquet('{v}/sections_view.parquet') GROUP BY 1 ORDER BY 2 DESC, 1""").fetchall())}
        for sp, in con.execute(f"SELECT DISTINCT split FROM read_parquet('{v}/packets_view.parquet')").fetchall():
            ch = sorted(x for (x,) in con.execute(f"SELECT chars FROM read_parquet('{v}/packets_view.parquet') WHERE split=?", [sp]).fetchall())
            rep[sp] = {"packets": len(ch), "chars_total": sum(ch), "chars_p50": ch[len(ch) // 2], "chars_p90": ch[int(len(ch) * .9)],
                       "chars_max": ch[-1], "packets_within_chars": {str(b): sum(1 for x in ch if x <= b) for b in BUDGETS}}
        json.dump(rep, open(os.path.join(v, "inventory.json"), "w"), indent=1); print(json.dumps(rep, indent=1)[:1500])


if __name__ == "__main__":
    main()
