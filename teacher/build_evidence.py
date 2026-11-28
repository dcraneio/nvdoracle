"""Evidence packets for the teacher-training set (runs on datahost; one module 2026-10-25).

Evidence text comes from the existing parse layer (format conversion only, no sectioning or
cleaning), joined to the raw fetch indexes for fetch time and raw hash.

Writes OUT/
  docs/                one row per document, as a line store (harness/refs/linestore.py; each line the document's JSON):
                       reference documents in parse-layer order, parts named by their first parse-layer row; bulk documents
                       after them, from row BULK_ROW0; rows of duplicate document ids listed in docs/_drop.json
  packets.jsonl.gz     one row per CVE in the NVD pull: description, CNA assessment, doc ids, split / holdout tag
  nvd_stage2.jsonl.gz  NVD's own vectors (stage 2 only; never in a packet)
  build_meta.json      input hashes, counts, rules, timings
  build.log
and with --boiler-out PKL the boilerplate model (teacher/boiler_model.py rules), tallied from the same reference documents in
the same order.

How it runs: each worker reads one row group of the parse-layer line store (--merged-store), converts its rows and writes that
group's docs part itself; the main process gets per-document metadata only (doc id, CVEs, counters, boilerplate keys) and decides
duplicate ids in input order. Bulk sources and NVD pages are converted on the same pool, in order. Input lines are decoded as
UTF-8 with errors="replace"; a raw carriage return stops the run (line splitting of the source would be ambiguous). The JUNK
tags are checked only on texts under 4,000 characters (their own condition) and VEC only on texts containing "AV:" (every VEC
match contains it). Outputs are compressed through harness/refs/gzpipe.py (docs: zstd parts; packets and NVD stage 2: gzip -9).
Proof runs only: EVIDENCE_INDEX_UTC_MAX=<ISO> keeps fetch-index rows with utc <= that time.

  python3 teacher/build_evidence.py --out DIR --merged-store DIR [--boiler-out PKL] [--workers N]
Ctrl+C / SIGTERM stop the run cleanly (workers ignore SIGINT; pools terminated in finally; partial outputs stay .tmp).
"""
import argparse, ast, glob, gzip, hashlib, json, os, re, signal, subprocess, sys, threading, time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from multiprocessing import get_context

import pyarrow as pa, pyarrow.parquet as pq
from analysis.paths import DATA  # NVDORACLE_DATA, else <repo>/data

from harness.refs import gzpipe, linestore
from teacher import boiler_model as bm

T = DATA + "/teacher/inputs"
DEF = {
    "nvd": f"{T}/nvd-cves-20260926/pages",
    "split": DATA + "/derived/split-era-20260927.json",
    "index_globs": [f"{T}/raw-index-desktop/**/index*.jsonl", DATA + "/refs/**/index*.jsonl"],
    "bulk": {
        "cvelist": (DATA + "/derived/bulk-sections-cvelist-20260927.jsonl.gz", "2026-09-27T21:25:07Z"),
        "redhat_vex": (DATA + "/derived/bulk-sections-redhat_vex-20260927.jsonl.gz", None),
        "suse_csaf": (DATA + "/derived/bulk-sections-suse_csaf-20260927.jsonl.gz", None),
        "wordfence": (DATA + "/derived/bulk-sections-wordfence-20260927.jsonl.gz", None),
        "msrc": (DATA + "/derived/msrc-sections-20260927.jsonl.gz", None),
    },
    "msrc_index": DATA + "/refs/20260927/msrc/index.jsonl",
}
RECORD_SITES = {"nvd.nist.gov", "cve.org", "www.cve.org", "cve.mitre.org"}
JUNK = [("bot_wall", re.compile(r"Validating human interface|Please hold|Just a moment\.\.\.|Checking your browser|"
                                r"Verify you are human|Attention Required! \| Cloudflare|captcha|Automated traffic protection", re.I)),
        ("access_denied", re.compile(r"^\s*(Access Denied|403 Forbidden|Forbidden|404 Not Found|Page not found)\b", re.I)),
        ("needs_js", re.compile(r"(enable|turn on) JavaScript|requires JavaScript", re.I))]
VEC = re.compile(r"(?:CVSS:3\.[01]/)?AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]")
BULK_ROW0 = 900_000_000
UTC_MAX = os.environ.get("EVIDENCE_INDEX_UTC_MAX")

# per-run state, set by main() before the pools fork
IDX, MSRC, SPLIT_OF, CVE_DOCS, DOCS, BOILER = {}, {}, {}, {}, None, False


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""):
            h.update(b)
    return h.hexdigest()


def as_list(v):
    if isinstance(v, list):
        return v
    if isinstance(v, str) and v.startswith("["):
        try:
            return ast.literal_eval(v)
        except Exception:
            return re.findall(r"CVE-\d{4}-\d{4,}", v)
    return [v] if v else []


def tag(text):
    flags = {}
    if len(text) < 4000:
        head = text[:3000]
        for name, rx in JUNK:
            if rx.search(head):
                flags["nonevidence"] = name
                break
    if "AV:" in text:
        vecs = sorted(set(m if m.startswith("CVSS:") else "CVSS:3.x/" + m for m in VEC.findall(text)))
        if vecs:
            flags["cvss_vectors"] = vecs[:20]
    return flags


def load_index(globs, log):
    """url -> fetch rows with status ok (and utc <= EVIDENCE_INDEX_UTC_MAX when set)"""
    idx, files, n = defaultdict(list), [], 0
    for g in globs:
        for p in sorted(glob.glob(g, recursive=True)):
            files.append(p)
            store = p.split("/raw-index-desktop/")[-1] if "/raw-index-desktop/" in p else p.split("/refs/")[-1]
            store = store.rsplit("/index", 1)[0]
            with open(p, encoding="utf-8", errors="replace") as f:
                for l in f:
                    try:
                        x = json.loads(l)
                    except Exception:
                        continue
                    if x.get("status") != "ok" or not x.get("url"):
                        continue
                    if UTC_MAX and (x.get("utc") or "")[:19] > UTC_MAX:
                        continue
                    n += 1
                    idx[x["url"]].append({"store": store, "stage": x.get("stage") or x.get("lane"), "utc": x.get("utc"),
                                          "raw_sha256": x.get("sha256"), "snapshot_ts": x.get("snapshot_ts")})
    log(f"index: {len(files)} files, {n} ok rows, {len(idx)} urls")
    return idx, files


# ---------------------------------------------------------------------------------------------------------------- workers

def winit():
    signal.signal(signal.SIGINT, signal.SIG_IGN); signal.signal(signal.SIGTERM, signal.SIG_DFL)


def ref_row(b):
    """one parse-layer row (bytes) -> ("err"|"rec"|"cr",) or ("doc", doc id, CVEs, counter increments, JSON line, boiler keys)"""
    if b"\r" in b:
        return ("cr",)
    x = json.loads(b.decode("utf-8", "replace"))
    if x.get("error") or not x.get("url"):
        return ("err",)
    host = (x.get("host") or "").lower()
    if host in RECORD_SITES:
        return ("rec",)
    stage, url = x.get("stage"), x["url"]
    did = "r:" + hashlib.sha256(f"{stage}\n{url}".encode()).hexdigest()[:20]
    text = "\n\n".join(b for b in as_list(x.get("blocks")) if isinstance(b, str))
    cves = sorted(set(as_list(x.get("cves"))))
    rows = IDX.get(url, [])
    same = [r for r in rows if r["stage"] == stage] or rows
    best = max(same, key=lambda r: r["utc"] or "") if same else None
    inc = [("fetch_" + ("matched_stage" if rows and same is not rows else "matched_url_only" if rows else "unmatched"), 1)]
    flags = tag(text)
    if not text.strip():
        flags["nonevidence"] = "empty"
    inc += [("nonevidence_" + flags.get("nonevidence", "none"), 1), ("docs_with_cvss_vector", int("cvss_vectors" in flags))]
    line = json.dumps({"doc_id": did, "kind": "reference", "stage": stage, "url": url, "host": host, "cves": cves,
                       "fetch": ({k: best[k] for k in ("store", "utc", "raw_sha256", "snapshot_ts")} | {"index_matches": len(same)}) if best else None,
                       "parse_fix": x.get("fix"), "text": text, "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
                       "chars": len(text), "flags": flags}, ensure_ascii=False)
    return ("doc", did, cves, inc, line, (host, bm.doc_keys(text)) if BOILER else None)


def ref_group(job):
    """one row group of the parse-layer store -> its docs part (written here) and per-row metadata, in row order"""
    p, g = job
    rows, lines = linestore.read_group(p, g)
    meta, orows, olines = [], [], []
    for r, l in zip(rows, lines):
        x = ref_row(l.encode("utf-8"))
        if x[0] != "doc":
            meta.append((x[0],)); continue
        _, did, cves, inc, line, bk = x
        orows.append(r); olines.append(line)
        meta.append(("doc", r, did, cves, inc, bk))
    if orows:
        part = os.path.join(DOCS, f"part-{orows[0]:09d}.parquet")
        pq.write_table(pa.table({"row": pa.array(orows, pa.int64()), "line": pa.array(olines, pa.large_string())}, schema=linestore.SCHEMA),
                       part + ".tmp", compression="zstd", row_group_size=max(1, len(orows)))
        os.replace(part + ".tmp", part)
    return meta


def bulk_rows(job):
    """(source, fetch utc, [raw lines]) -> [("cr"|"doc", doc id, CVE, counter increments, JSON line)]"""
    src, utc, lines = job
    out = []
    for b in lines:
        if b"\r" in b:
            out.append(("cr", None, None, None, None)); continue
        x = json.loads(b.decode("utf-8", "replace"))
        cve, text = x.get("cve"), x.get("text") or ""
        did = "b:" + hashlib.sha256(f"{src}\n{x.get('doc')}\n{cve}".encode()).hexdigest()[:20]
        fu, fs = (MSRC.get(x.get("doc"), (None, None)) if src == "msrc" else (utc, None))
        flags = tag(text)
        if not text.strip():
            flags["nonevidence"] = "empty"
        extra = {"ms_vector": x.get("ms_vector")} if src == "msrc" and x.get("ms_vector") not in (None, "None") else {}
        line = json.dumps({"doc_id": did, "kind": "bulk", "stage": src, "url": None, "host": None, "cves": [cve],
                           "source_doc": x.get("doc"), "fetch": {"store": "bulk-20260927" if src != "msrc" else "20260927/msrc",
                                                                  "utc": fu, "raw_sha256": fs}, "text": text,
                           "text_sha256": hashlib.sha256(text.encode()).hexdigest(), "chars": len(text), "flags": flags} | extra,
                          ensure_ascii=False)
        out.append(("doc", did, cve, [("docs_bulk_" + src, 1), ("docs_with_cvss_vector", int("cvss_vectors" in flags))], line))
    return out


def nvd_page(p):
    """one NVD page -> [(split, has NVD v3.1, has docs, packet line, stage-2 line)]"""
    out = []
    with gzip.open(p, "rt", encoding="utf-8") as f:
        vs = json.load(f)["vulnerabilities"]
    for v in vs:
        r = v["cve"]; cve = r["id"]
        desc = next((d["value"] for d in r.get("descriptions", []) if d.get("lang") == "en"), "")
        m = r.get("metrics", {})
        v31 = m.get("cvssMetricV31", [])
        nvd31 = [x for x in v31 if x.get("source") == "nvd@nist.gov"]
        cna = [{"source": x.get("source"), "type": x.get("type"), "vector": x["cvssData"]["vectorString"]}
               for x in v31 + m.get("cvssMetricV30", []) if x.get("source") != "nvd@nist.gov"]
        sp = SPLIT_OF.get(cve, "unsplit")
        dids = CVE_DOCS.get(cve, [])
        pk = json.dumps({"cve": cve, "split": sp, "holdout": sp in ("test", "ctivsp"),
                         "published": r.get("published"), "last_modified": r.get("lastModified"),
                         "vuln_status": r.get("vulnStatus"), "cna_source": r.get("sourceIdentifier"),
                         "description": desc, "description_sha256": hashlib.sha256(desc.encode()).hexdigest(),
                         "cna_assessment": cna, "doc_ids": dids, "n_docs": len(dids)}, ensure_ascii=False) + "\n"
        s2 = json.dumps({"cve": cve, "nvd_v31": [{"type": x.get("type"), "vector": x["cvssData"]["vectorString"]} for x in nvd31],
                         "nvd_v30": [x["cvssData"]["vectorString"] for x in m.get("cvssMetricV30", []) if x.get("source") == "nvd@nist.gov"]}) + "\n"
        out.append((sp, bool(nvd31), bool(dids), pk, s2))
    return out


# ---------------------------------------------------------------------------------------------------------------- driver

STOP = threading.Event()  # set before a pool is terminated, so a feeder blocked on the window lets go


def ordered(pool, f, items, window):
    """pool.imap(f, items) with at most `window` jobs in flight, so the input is never read far ahead of the consumer"""
    sem = threading.BoundedSemaphore(window)

    def gen():
        for it in items:
            while not sem.acquire(timeout=0.2):
                if STOP.is_set():
                    return
            if STOP.is_set():
                return
            yield it
    for r in pool.imap(f, gen(), chunksize=1):
        sem.release()
        yield r


def raw_lines(p):
    """raw lines of a compressed file, decompressed by a child process (killed on exit)"""
    pr = subprocess.Popen(gzpipe.read_cmd(p), stdout=subprocess.PIPE, bufsize=1 << 24)
    try:
        yield from pr.stdout
    finally:
        pr.kill(); pr.wait()


def chunked(it, n):
    buf = []
    for x in it:
        buf.append(x)
        if len(buf) >= n:
            yield buf; buf = []
    if buf:
        yield buf


def main():
    global IDX, MSRC, SPLIT_OF, CVE_DOCS, DOCS, BOILER
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True); ap.add_argument("--merged-store", required=True); ap.add_argument("--boiler-out")
    ap.add_argument("--workers", type=int, default=int(os.environ.get("EVIDENCE_WORKERS", os.cpu_count() or 4)))
    a = ap.parse_args(); BOILER = bool(a.boiler_out)
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    os.makedirs(a.out, exist_ok=True); DOCS = os.path.join(a.out, "docs")
    if os.path.isdir(DOCS) and linestore.parts(DOCS):
        raise SystemExit(f"{DOCS} already holds parts")
    os.makedirs(DOCS, exist_ok=True)
    logf = open(os.path.join(a.out, "build.log"), "a", encoding="utf-8")

    def log(s):
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {s}"
        print(line, flush=True); logf.write(line + "\n"); logf.flush()

    t0 = time.time(); TM = {}
    own = sha256_file(os.path.abspath(__file__))
    meta = {"script": "teacher/build_evidence.py", "script_sha256": own,
            "ruling": "2026-10-10: evidence from the parse layer joined to the raw indexes",
            "inputs": {}, "rules": {"record_sites_excluded": sorted(RECORD_SITES), "nonevidence_tags": [n for n, _ in JUNK] + ["empty"],
                                    "holdout_splits": ["test", "ctivsp"]}, "counts": Counter()}
    if UTC_MAX:
        meta["index_utc_max"] = UTC_MAX
    log("hashing inputs")
    paths = {"split": DEF["split"]} | {"bulk_" + k: p for k, (p, _) in DEF["bulk"].items()}
    paths["nvd_manifest"] = os.path.join(os.path.dirname(DEF["nvd"]), "manifest.json")
    with ThreadPoolExecutor(len(paths)) as ex:  # hashlib releases the GIL
        hs = dict(zip(paths, ex.map(sha256_file, paths.values())))
    meta["inputs"]["merged_store"] = {"path": a.merged_store, "rows": linestore.count(a.merged_store), "parts": len(linestore.parts(a.merged_store))}
    for k in paths:
        meta["inputs"][k] = {"path": paths[k], "sha256": hs[k]}
    IDX, ifiles = load_index(DEF["index_globs"], log)
    meta["inputs"]["index_files"] = len(ifiles)
    with open(DEF["split"]) as f:
        split = json.load(f)["ids"]
    SPLIT_OF = {c: s for s, ids in split.items() for c in ids}
    with open(DEF["msrc_index"]) as f:
        for l in f:
            x = json.loads(l)
            if x.get("file"):
                MSRC[os.path.basename(x["file"])] = (x.get("utc"), x.get("sha256"))
    TM["setup_s"] = round(time.time() - t0, 1)
    c = meta["counts"]; cve_docs = defaultdict(list); seen = set(); drop = []
    tally = bm.Tally() if BOILER else None
    W = a.workers
    pool = get_context("fork").Pool(W, initializer=winit)
    try:
        log("parse layer from the line store"); t1 = time.time()
        jobs = [(p, g) for p, g, *_ in linestore.groups(a.merged_store)]
        i = -1
        for group in ordered(pool, ref_group, jobs, 4 * W):
            for r in group:
                i += 1
                if r[0] == "err":
                    c["merged_error_rows"] += 1; continue
                if r[0] == "rec":
                    c["record_site_excluded"] += 1; continue
                if r[0] == "cr":
                    raise SystemExit("raw carriage return in the parse layer: line splitting of the source would be ambiguous")
                _, row, did, cves, inc, bk = r
                if did in seen:
                    c["duplicate_doc_rows"] += 1; drop.append(row); continue
                seen.add(did)
                for k, v in inc:
                    c[k] += v
                c["docs_reference"] += 1
                for cv in cves:
                    cve_docs[cv].append(did)
                if tally is not None:
                    tally.add(*bk)
                if i % 50000 == 0:
                    log(f"  {i} rows, {c['docs_reference']} docs")
        TM["parse_layer_s"] = round(time.time() - t1, 1); t1 = time.time()
        row, buf, size = BULK_ROW0, [], 0
        for src, (p, utc) in DEF["bulk"].items():
            log(f"bulk {src}")
            for res in ordered(pool, bulk_rows, ((src, utc, ch) for ch in chunked(raw_lines(p), 256)), 4 * W):
                for kind, did, cve, inc, line in res:
                    if kind == "cr":
                        raise SystemExit("raw carriage return in a bulk file: line splitting of the source would be ambiguous")
                    if did in seen:
                        c["duplicate_doc_rows"] += 1; continue
                    seen.add(did)
                    for k, v in inc:
                        c[k] += v
                    buf.append(line); size += len(line.encode("utf-8")) + 1; cve_docs[cve].append(did)
                    if size >= 256 << 20:
                        row += linestore.write_part(DOCS, row, buf); buf, size = [], 0
        if buf:
            row += linestore.write_part(DOCS, row, buf)
        if drop:
            with open(os.path.join(DOCS, "_drop.json"), "w") as f:
                json.dump(sorted(drop), f)
        TM["bulk_s"] = round(time.time() - t1, 1)
    finally:
        STOP.set(); pool.terminate(); pool.join(); STOP.clear()
        for f in os.listdir(DOCS):
            if f.endswith(".tmp"):
                os.remove(os.path.join(DOCS, f))
    log("packets from the NVD pull"); t1 = time.time()
    CVE_DOCS = cve_docs
    pages = sorted(glob.glob(os.path.join(DEF["nvd"], "page_*.json.gz")))
    pool = get_context("fork").Pool(W, initializer=winit)
    try:
        with gzpipe.open_write(os.path.join(a.out, "packets.jsonl.gz.tmp"), level=9) as pk, \
             gzpipe.open_write(os.path.join(a.out, "nvd_stage2.jsonl.gz.tmp"), level=9) as s2:
            for res in pool.imap(nvd_page, pages, chunksize=1):
                for sp, has31, hasd, pl, sl in res:
                    pk.write(pl); s2.write(sl)
                    c["packets"] += 1; c["packets_split_" + sp] += 1; c["packets_with_nvd_v31"] += has31; c["packets_with_docs"] += hasd
    finally:
        STOP.set(); pool.terminate(); pool.join(); STOP.clear()
    for n in ("packets.jsonl.gz", "nvd_stage2.jsonl.gz"):
        os.replace(os.path.join(a.out, n + ".tmp"), os.path.join(a.out, n))
    TM["packets_s"] = round(time.time() - t1, 1)
    meta["seconds"] = round(time.time() - t0); meta["stage_seconds"] = TM; meta["workers"] = W
    meta["counts"] = dict(sorted(c.items()))
    meta["outputs"] = {"docs_store": {"path": DOCS, "rows": linestore.count(DOCS), "parts": len(linestore.parts(DOCS)), "dropped": len(drop)},
                       **{n: sha256_file(os.path.join(a.out, n)) for n in ("packets.jsonl.gz", "nvd_stage2.jsonl.gz")}}
    with open(os.path.join(a.out, "build_meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    if tally is not None:
        tally.write(a.boiler_out, {"seconds": meta["seconds"], "script_sha256": own, "rules_module_sha256": sha256_file(bm.__file__),
                                   "built_by": "teacher/build_evidence.py --boiler-out (same documents, same order as boiler_model.py over the docs)"})
    log("done " + json.dumps(meta["counts"]) + " " + json.dumps(TM))
    logf.close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
