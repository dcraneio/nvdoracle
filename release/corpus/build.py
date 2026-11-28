#!/usr/bin/env python3
"""Build the reference-corpus release from a gold sections file: licensed text where the source's license allows it, pointers
for everything else, Exploit-DB left out.

Every row of the sections file lands in exactly one place, by its source (the row's 'stage') and release/corpus/license_map.json:
  text      text.parquet      row, cve, source, url, fetched_utc, license, attribution, notice, text, chars, sha256
  pointer   pointers.parquet  row, cve, source, host, url, fetched_utc, archive_url, chars, sha256
  drop      counted in the manifest only
row is the 0-based line number in the sections file, so either file joins back to anything keyed on the gold sections.
sha256 and chars are of the row's section text (UTF-8), so a holder of the text can check it against a pointer.

url: the source's own public address. For the bulk sources the sections file holds an internal id, resolved here from the
source's own documents: the CVE record page (cvelist), each Red Hat / SUSE CSAF file's self link ('Canonical URL' / 'URL of
this CSAF notice'), the Wordfence record's link from its references, the GitHub Advisory Database page for the advisory id,
and the Microsoft Security Update Guide page for the CVE (msrc, pointers). Fetched sources keep the fetched URL.
fetched_utc: for fetched sources, the latest successful fetch of that URL in the fetch-store indexes (index*.jsonl under every
--index-root; the URL or its final URL after redirects); blank when no index entry matches. For bulk sources, the download time
recorded with the bulk file, or the license map's fetched_utc for a source copied whole at one time. Wayback rows take the snapshot URL from their index entry as archive_url; other pointers get a
Wayback lookup at the fetch time (or the calendar when there is none).
notice: per-record copyright block where the source carries one (Wordfence 'copyrights', JSON); the release's LICENSES/ and
NOTICE.md carry the license texts.

Usage: PYTHONPATH=<repo root>:<pyarrow> python3 release/corpus/build.py --sections GZ --bulk DIR --index-root DIR [--index-root DIR ...]
       --out DIR [--license-map JSON]
Writes OUT/text.parquet, OUT/pointers.parquet, OUT/manifest.json, and copies LICENSES/ and CARD.md (as README.md) from
release/corpus/. Single process; Ctrl+C stops it and the tar readers."""
import argparse, collections, datetime, glob, gzip, hashlib, json, os, re, shutil, signal, subprocess, sys, tarfile, time

import pyarrow as pa
import pyarrow.parquet as pq

HERE = os.path.dirname(os.path.abspath(__file__))
WF_PAGE = "https://www.wordfence.com/threat-intel/vulnerabilities/id/"
GHSA_ID = re.compile(r"(GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})", re.I)


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 24), b""):
            h.update(b)
    return h.hexdigest()


def read_utc(p):
    return open(p, encoding="utf-8").read().strip()


def tar_members(path, decompress, want):
    """{member name: parsed JSON} for the members in `want`, streamed through an external decompressor."""
    proc = subprocess.Popen(decompress + [path], stdout=subprocess.PIPE)
    out = {}
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as t:
            for m in t:
                if m.isfile() and m.name in want:
                    out[m.name] = json.load(t.extractfile(m))
        proc.wait()
        if proc.returncode:
            raise SystemExit(f"{decompress[0]} failed on {path} ({proc.returncode})")
    finally:
        if proc.poll() is None:
            proc.kill(); proc.wait()
    return out


def self_url(doc, base):
    """The CSAF document's self reference that ends with its own file name."""
    for r in doc.get("document", {}).get("references", []):
        if r.get("category") == "self" and r.get("url", "").endswith("/" + base):
            return r["url"]
    return None


def fetch_index(roots):
    """URL -> latest successful fetch time, and wayback snapshot URLs, from every index*.jsonl under the roots."""
    when, snap, files = {}, {}, 0
    for root in roots:
        for f in sorted(glob.glob(os.path.join(root, "**", "index*.jsonl"), recursive=True)):
            files += 1
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if r.get("status") != "ok" or not r.get("url") or not r.get("utc"):
                        continue
                    for u in {r["url"], r.get("final_url") or r["url"]}:
                        if r["utc"] > when.get(u, ""):
                            when[u] = r["utc"]
                            if r.get("snapshot"):
                                snap[u] = r["snapshot"]
    return when, snap, files


def wayback(url, utc):
    if utc:
        return "https://web.archive.org/web/%s/%s" % (re.sub(r"\D", "", utc)[:14], url)
    return "https://web.archive.org/web/*/" + url


def main():
    signal.signal(signal.SIGINT, signal.default_int_handler)
    ap = argparse.ArgumentParser()
    ap.add_argument("--sections", required=True); ap.add_argument("--bulk", required=True)
    ap.add_argument("--index-root", action="append", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--license-map", default=os.path.join(HERE, "license_map.json"))
    a = ap.parse_args(); t0 = time.time()
    lm = json.load(open(a.license_map, encoding="utf-8")); stages = lm["stages"]; default = lm["default"]
    B = a.bulk
    bulk_utc = {"cvelist": read_utc(B + "/cvelistV5.fetched_utc"), "redhat_vex": read_utc(B + "/redhat-vex/fetched_utc.txt"),
                "suse_csaf": read_utc(B + "/suse-csaf/fetched_utc.txt"), "wordfence": read_utc(B + "/wordfence/fetched_utc.txt")}
    when, snap, nidx = fetch_index(a.index_root)
    print("index files %d, dated URLs %d (%.0f s)" % (nidx, len(when), time.time() - t0), flush=True)

    # first pass: which bulk documents the text rows need
    need = {"redhat_vex": set(), "suse_csaf": set()}
    with gzip.open(a.sections, "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line); s = r["stage"]
            if s in need:
                need[s].add(r["url"].split(":", 1)[1])
    rh = tar_members(B + "/redhat-vex/csaf_vex_2026-09-27.tar.zst", ["zstd", "-dc"], need["redhat_vex"])
    su = tar_members(B + "/suse-csaf/csaf.tar.bz2", ["bzip2", "-dc"], need["suse_csaf"])
    rh_url = {k: self_url(d, os.path.basename(k)) for k, d in rh.items()}; su_url = {k: self_url(d, os.path.basename(k)) for k, d in su.items()}
    del rh, su
    wf = json.load(open(B + "/wordfence/production.json", encoding="utf-8"))
    msrc_utc = {}
    for root in a.index_root:
        for p in glob.glob(os.path.join(root, "**", "msrc", "index.jsonl"), recursive=True):
            for line in open(p, encoding="utf-8"):
                r = json.loads(line)
                if r.get("status") == "ok":
                    msrc_utc[r["id"] + ".json.gz"] = max(r["utc"], msrc_utc.get(r["id"] + ".json.gz", ""))
    print("bulk documents read: red hat %d, suse %d, wordfence %d (%.0f s)" % (len(rh_url), len(su_url), len(wf), time.time() - t0), flush=True)

    T = collections.defaultdict(list); P = collections.defaultdict(list)
    cnt = collections.defaultdict(collections.Counter); missing = collections.Counter()
    with gzip.open(a.sections, "rt", encoding="utf-8") as f:
        for i, line in enumerate(f):
            r = json.loads(line); s = r["stage"]; spec = stages.get(s, default); cls = spec["class"]
            cnt[s]["rows"] += 1; cnt[s][cls] += 1
            if cls == "drop":
                continue
            text = r["text"]; b = text.encode("utf-8"); h = hashlib.sha256(b).hexdigest(); cve = r["cve"]; u = r["url"]; notice = None
            if s == "cvelist":
                url, utc = "https://www.cve.org/CVERecord?id=" + cve, bulk_utc[s]
            elif s == "redhat_vex":
                url, utc = rh_url.get(u.split(":", 1)[1]), bulk_utc[s]
            elif s == "suse_csaf":
                url, utc = su_url.get(u.split(":", 1)[1]), bulk_utc[s]
            elif s == "wordfence":
                rec = wf.get(u.split(":", 1)[1]) or {}
                url = next((x.split("?", 1)[0] for x in rec.get("references", []) if x.startswith(WF_PAGE)), None)
                utc = bulk_utc[s]; notice = json.dumps(rec.get("copyrights"), ensure_ascii=False) if rec.get("copyrights") else None
            elif s == "msrc":
                url, utc = "https://msrc.microsoft.com/update-guide/vulnerability/" + cve, msrc_utc.get(u.split(":", 1)[-1] if ":" in u else u)
            elif s == "ghsa":
                m = GHSA_ID.search(u); url = "https://github.com/advisories/" + m.group(1) if m else u; utc = when.get(u)
            else:
                url, utc = u, when.get(u)
            if spec.get("fetched_utc"):  # a source copied whole at one time (license_map: fetched_utc, fetched_note)
                utc = spec["fetched_utc"]
            if not url:
                missing[s + ":url"] += 1; url = u
            if not utc:
                missing[s + ":fetched_utc"] += 1
            if cls == "text":
                for k, v in (("row", i), ("cve", cve), ("source", s), ("url", url), ("fetched_utc", utc), ("license", spec["license"]),
                             ("attribution", spec["attribution"]), ("notice", notice), ("text", text), ("chars", len(text)), ("sha256", h)):
                    T[k].append(v)
            else:
                for k, v in (("row", i), ("cve", cve), ("source", s), ("host", r.get("host")), ("url", url), ("fetched_utc", utc),
                             ("archive_url", snap.get(u) or wayback(url, utc)), ("chars", len(text)), ("sha256", h)):
                    P[k].append(v)
    del wf
    os.makedirs(a.out, exist_ok=True)
    shutil.copytree(os.path.join(HERE, "LICENSES"), os.path.join(a.out, "LICENSES"), dirs_exist_ok=True)
    shutil.copyfile(os.path.join(HERE, "CARD.md"), os.path.join(a.out, "README.md"))
    tt = pa.table({k: T[k] for k in T}); pt = pa.table({k: P[k] for k in P})
    pq.write_table(tt, os.path.join(a.out, "text.parquet"), compression="zstd", compression_level=9)
    pq.write_table(pt, os.path.join(a.out, "pointers.parquet"), compression="zstd", compression_level=9)
    total = sum(c["rows"] for c in cnt.values()); by = collections.Counter()
    for c in cnt.values():
        for k in ("text", "pointer", "drop"):
            by[k] += c[k]
    if by["text"] + by["pointer"] + by["drop"] != total or len(tt) != by["text"] or len(pt) != by["pointer"]:
        raise SystemExit("row reconciliation failed: %s total %d" % (dict(by), total))
    man = {"built_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "script_sha256": sha_file(os.path.abspath(__file__)), "license_map_sha256": sha_file(a.license_map),
           "inputs": {"sections": {"path": os.path.basename(a.sections), "sha256": sha_file(a.sections)},
                      "bulk_fetched_utc": bulk_utc, "index_files": nidx},
           "rows": {"total": total, **dict(by)}, "missing": dict(missing),
           "by_source": {s: {**dict(c), "class": stages.get(s, default)["class"]} for s, c in sorted(cnt.items(), key=lambda x: -x[1]["rows"])},
           "files": {n: {"rows": pq.ParquetFile(os.path.join(a.out, n)).metadata.num_rows, "bytes": os.path.getsize(os.path.join(a.out, n)),
                         "sha256": sha_file(os.path.join(a.out, n))} for n in ("text.parquet", "pointers.parquet")},
           "seconds": round(time.time() - t0, 1)}
    json.dump(man, open(os.path.join(a.out, "manifest.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: man[k] for k in ("rows", "missing", "files", "seconds")}, indent=1))


if __name__ == "__main__":
    main()
