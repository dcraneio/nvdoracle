#!/usr/bin/env python3
"""Parse step for the fetch closeout (2026-10-10): every usable document from every lane of every store, plus the attribution
texts, into parsed rows for merge_parsed.py. parsing code follows refetch_parse.py (kept unchanged, pinned).

Per store (STORE=WORKLIST arguments), one document per URL, first usable source in this order:
  web (ok, not weak, not a landing redirect) > browser (refetch_common.browser_ok) > render (refetch_common.render_ok; visible text)
  > paced (Patchstack HTML) > svn (WordPress plugin file or diff) > swh (Software Heritage file) > wayback (capture of the URL itself)
  > web_weak (ok but weak, not a landing redirect) > unparsed (UNPARSED_DIR, only for the store named first)
Excluded: label-source / CVE record hosts (nvd.nist.gov, web.nvd.nist.gov, cve.org, www.cve.org, cve.mitre.org).
Attribution rows (ATTR_DIR): pass-2 (CERT@VDE rewrite, Samsung bulletin entries) and pass-3 line matches (Nagios/Foxit) become rows
with url "<source_url>#attr-<method>-<cve>", cves [cve], stage "attribution_<method>"; pass-1 same-site pages become CVE additions
written to OUT_PARSED.cve_extra.jsonl ({url, add_cves}) for merge_parsed.py to union into the existing page row.
Output: OUT_PARSED rows {stage, url, host, cves, blocks, fix}, OUT_PARSED.cve_extra.jsonl, OUT_PARSED.summary.json.
Parallel (PARSE_WORKERS, default 40); workers ignore SIGINT; the parent terminates the pool on Ctrl+C / SIGTERM.
Usage: python harness/refs/closeout_parse.py OUT_PARSED UNPARSED_DIR ATTR_DIR STORE=WORKLIST [STORE=WORKLIST ...]
(the HTML/JSON/text splitters are harness/refs/refs_parse.py; the old
REFS_PARSE_DIR argument, which only put refs_parse.py on the import path, is gone)
r2 (2026-10-24, reproducibility and speed): the original wrote rows in worker completion order (imap_unordered), so two
runs gave the same rows in different orders and the near-duplicate pick downstream could differ. r2 writes rows in task order (ordered
imap; tasks are sorted by URL within each store, stores in argument order), reads browser/render index files in sorted path order, and
compresses through pigz (level 9, as before). Same rows as the original.
"""
import collections, glob, gzip, hashlib, json, multiprocessing as mp, os, re, signal, sys, time

from harness.refs import gzpipe
from harness.refs import refetch_common as rc
from harness.refs.refs_parse import html_blocks, json_blocks, split

OUT = UNP = ATTR = None; PAIRS = []  # set by main() from the command line
W = int(os.environ.get("PARSE_WORKERS", "40"))
EXCLUDE_HOSTS = {"nvd.nist.gov", "web.nvd.nist.gov", "cve.org", "www.cve.org", "cve.mitre.org"}
CHARSET = re.compile(rb"charset=[\"']?([A-Za-z0-9_\-]+)", re.I)
host_of = lambda u: re.sub(r"^https?://([^/:]+).*", r"\1", u).lower()


def decode(b, ctype, host):
    if b[:2] == b"\x1f\x8b":
        try:
            b = gzip.decompress(b)
        except OSError:
            pass
    if b.startswith(b"\xef\xbb\xbf"):
        return b[3:].decode("utf-8", "replace")
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", "replace")
    cands = []
    m = CHARSET.search((ctype or "").encode()) or CHARSET.search(b[:4096])
    if m:
        cands.append(m.group(1).decode("ascii", "ignore"))
    cands.append("utf-8")
    if host.endswith(".kr"):
        cands.append("cp949")
    for enc in cands:
        try:
            return b.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return b.decode("cp1252", "replace")


def pdf_blocks(b, split):
    import pypdfium2 as pdfium
    doc = pdfium.PdfDocument(b); out = []
    try:
        for i in range(len(doc)):
            page = doc[i]; tp = page.get_textpage()
            out.extend(split(tp.get_text_range().replace("\r\n", "\n")))
            tp.close(); page.close()
    finally:
        doc.close()
    return out


def init():
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def work(task):
    src, url, path, ctype, cves, store = task
    host = host_of(url); fix = f"closeout_20261010_{src}"
    try:
        b = gzip.open(path).read() if path.endswith(".gz") else open(path, "rb").read()
        if src in ("browser", "render"):
            t = b.decode("utf-8", "replace")
            blocks = [x for x in (" | ".join(c.strip() for c in ln.split("\t") if c.strip()) for ln in t.split("\n")) if x]
        elif src in ("svn", "swh"):
            blocks = split(decode(b, "text/plain", host))
        elif b[:5] == b"%PDF-" or (b[:2] == b"\x1f\x8b" and gzip.decompress(b)[:5] == b"%PDF-"):
            blocks = pdf_blocks(b if b[:5] == b"%PDF-" else gzip.decompress(b), split)
        else:
            raw = decode(b, ctype, host); s = raw.lstrip()
            if s[:1] in "{[" and ("json" in (ctype or "") or s[:1] == "{"):
                blocks = json_blocks(raw)
            elif "<" in raw[:4000]:
                blocks = html_blocks(raw)
            else:
                blocks = split(raw)
        return {"stage": f"closeout_{src}", "url": url, "host": host, "cves": cves, "blocks": blocks, "fix": fix, "store": store}
    except Exception as e:
        return {"stage": f"closeout_{src}", "url": url, "error": f"{type(e).__name__}: {str(e)[:100]}", "store": store}


def index_paths(store, sub):
    out = {}
    for p in sorted(glob.glob(os.path.join(store, sub, "**", "index.jsonl"), recursive=True)):
        for l in open(p, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(l)
            except ValueError:
                continue
            if r.get("file"):
                out[r["url"]] = os.path.join(os.path.dirname(p), r["file"])
    return out


def tasks():
    out, n, seen = [], collections.Counter(), set()
    unp = {}
    if UNP and os.path.exists(os.path.join(UNP, "unparsed_docs.jsonl")):
        for l in open(os.path.join(UNP, "unparsed_docs.jsonl"), encoding="utf-8"):
            r = json.loads(l); unp[r["url"]] = r
    for si, (store, wlp) in enumerate(PAIRS):
        name = store.rstrip("/").split("/")[-1]
        wl = {r["url"]: r for r in rc.load_worklist(wlp)}
        web, br, wb = rc.load_state(store); render, swh = rc.load_extra(store); paced = rc.load_paced(store); svn = rc.load_svn(store)
        bpath, rpath = index_paths(store, "browser"), index_paths(store, "render")
        urls = set(wl) | (set(unp) if si == 0 else set())
        for u in sorted(urls):
            if u in seen:
                continue
            if host_of(u) in EXCLUDE_HOSTS:
                n["excluded_label_source_host"] += 1; continue
            cves = wl[u]["cves"] if u in wl else unp[u]["cves"]
            w, b, r_, p_, s_, h_, wbk = web.get(u), br.get(u), render.get(u), paced.get(u), svn.get(u), swh.get(u), wb.get(u)
            land = lambda rec: rc.landing_redirect(u, (rec or {}).get("final_url"))
            if w and w["status"] == "ok" and not w.get("weak") and not land(w):
                t = ("web", u, os.path.join(store, "web", w["file"]), w.get("ctype"), cves)
            elif rc.browser_ok(b) and u in bpath:
                t = ("browser", u, bpath[u], "text/plain", cves)
            elif rc.render_ok(r_) and u in rpath:
                t = ("render", u, rpath[u], "text/plain", cves)
            elif p_ and p_.get("status") == "ok":
                t = ("paced", u, os.path.join(store, "paced", p_["file"]), "text/html", cves)
            elif s_ and s_.get("status") == "ok":
                t = ("svn", u, os.path.join(store, "svn", s_["file"]), "text/plain", cves)
            elif h_ and h_.get("status") == "ok":
                t = ("swh", u, os.path.join(store, "swh", h_["file"]), "text/plain", cves)
            elif wbk and wbk.get("status") == "ok" and not wbk.get("redirected_elsewhere"):
                t = ("wayback", u, os.path.join(store, "wayback", wbk["file"]), wbk.get("content_type"), cves)
            elif w and w["status"] == "ok" and not land(w):
                t = ("web_weak", u, os.path.join(store, "web", w["file"]), w.get("ctype"), cves)
            elif si == 0 and u in unp:
                r = unp[u]
                t = ("unparsed", u, os.path.join(UNP, "raw", r["store"], r["file"]), (r.get("rec") or {}).get("content_type"), cves)
            else:
                continue
            out.append(t + (name,)); n[f"{name}:{t[0]}"] += 1; seen.add(u)
    return out, n


def attribution_rows():
    rows, extra, n = [], collections.defaultdict(set), collections.Counter()
    p2 = os.path.join(ATTR, "pass2_attributions.jsonl.gz")
    for l in gzip.open(p2, "rt", encoding="utf-8") if os.path.exists(p2) else []:
        a = json.loads(l)
        rows.append({"stage": f"attribution_{a['method']}", "url": f"{a['source_url']}#attr-{a['method']}-{a['cve']}",
                     "host": host_of(a["source_url"]), "cves": [a["cve"]], "blocks": split(a["text"]), "fix": "attribution_20261010"})
        n[a["method"]] += 1
    p3 = os.path.join(ATTR, "version_match.jsonl.gz")
    for l in gzip.open(p3, "rt", encoding="utf-8") if os.path.exists(p3) else []:
        a = json.loads(l)
        if a.get("outcome") == "line_match":
            rows.append({"stage": "attribution_version_match", "url": f"{a['url']}#attr-version_match-{a['cve']}", "host": host_of(a["url"]),
                         "cves": [a["cve"]], "blocks": split(a["text"]), "fix": "attribution_20261010", "score": a.get("score")})
            n["version_match"] += 1
    p1 = os.path.join(ATTR, "same_site_matches.jsonl.gz")
    for l in gzip.open(p1, "rt", encoding="utf-8") if os.path.exists(p1) else []:
        a = json.loads(l); extra[a["match_url"]].add(a["cve"])
    n["same_site_pages"] = len(extra); n["same_site_cve_links"] = sum(len(v) for v in extra.values())
    return rows, extra, n


def main():
    global OUT, UNP, ATTR, PAIRS
    OUT, UNP, ATTR = sys.argv[1:4]; PAIRS = [a.split("=", 1) for a in sys.argv[4:]]
    t0 = time.time()
    todo, n = tasks()
    print(f"parse: {len(todo)} documents {dict(n)}; workers {W}", flush=True)
    pool = mp.Pool(W, initializer=init)
    stats = collections.Counter(); blocks0 = collections.Counter()
    try:
        with gzpipe.open_write(OUT + ".tmp", level=9) as fo:
            for r in pool.imap(work, todo, chunksize=8):
                key = f"{r.pop('store')}:{r['stage'][9:]}"
                if "error" in r:
                    stats[f"{key}:error"] += 1; continue
                if not r["blocks"]:
                    blocks0[key] += 1; continue
                fo.write(json.dumps(r, ensure_ascii=False) + "\n"); stats[f"{key}:rows"] += 1
            arows, extra, an = attribution_rows()
            for r in arows:
                if r["blocks"]:
                    fo.write(json.dumps(r, ensure_ascii=False) + "\n")
        os.replace(OUT + ".tmp", OUT)
        with open(OUT + ".cve_extra.jsonl", "w", encoding="utf-8") as f:
            for u, cs in sorted(extra.items()):
                f.write(json.dumps({"url": u, "add_cves": sorted(cs)}) + "\n")
    except KeyboardInterrupt:
        pool.terminate(); raise
    finally:
        pool.terminate(); pool.join()
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    summ = {"script_sha256": own, "stores": [s for s, _ in PAIRS],
            "documents": dict(n), "rows_and_errors": dict(stats), "empty_after_parse": dict(blocks0), "attribution": dict(an),
            "seconds": round(time.time() - t0, 1)}
    with open(OUT + ".summary.json", "w") as f:
        json.dump(summ, f, indent=1)
    print(json.dumps(summ, indent=1), flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    main()
