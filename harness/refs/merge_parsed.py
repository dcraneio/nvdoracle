"""Merge refetched parsed documents into a parsed file: rows with the same URL get the refetched blocks (and 'fix'); new URLs are
appended. 2026-10-08.
2026-10-10: documents from the CVE record sites themselves (nvd.nist.gov, cve.org, cve.mitre.org, incl. subdomains) are
dropped from both inputs -- the base file's Sep 26-27 copies were measured empty or site-title only. Counted as dropped_record_site.
2026-10-10: optional CVE_EXTRA jsonl ({url, add_cves}) unions extra CVE ids into existing rows of either input (same-site
attribution: a page already parsed that names a CVE whose own references never point at it). Counted as cve_extra_applied.
r2 (2026-10-24, speed; output must decompress to exactly merge_parsed.py 2c4023fe's): a base line whose url is not
replaced and gets no extra CVEs is written as read, without json parse / re-serialize, when its prefix gives the url and a non-empty
host ({"stage": "...", "url": "...", "host": "..."} with no escapes); every other line goes through r1's code. Valid because every base
line round-trips byte for byte through json.loads / json.dumps(ensure_ascii=False) (30,000 of 30,000 sampled, 2026-10-24; the full
output is compared in the proof). Files are read and written through pigz (gzpipe.py; level 3 as before).
r3 (2026-10-25): OUT_PARSED without a .gz/.zst suffix is written as a line store directory (linestore.py),
the same lines in the same order.
Usage: python harness/refs/merge_parsed.py BASE_PARSED ADD_PARSED OUT_PARSED SUMMARY_JSON [CVE_EXTRA]"""
import hashlib, json, os, re, sys
from urllib.parse import urlsplit

from harness.refs import gzpipe, linestore

RECORD_SITES = ("nvd.nist.gov", "cve.org", "cve.mitre.org")
PREFIX = re.compile(r'\{"stage": "[^"\\]*", "url": "([^"\\]*)", "host": "([^"\\]+)"')
def record_site(r):
    try:
        h = (r.get("host") or urlsplit(r["url"]).hostname or "").lower()
    except ValueError:
        return False
    return any(h == s or h.endswith("." + s) for s in RECORD_SITES)
def record_host(h):
    h = h.lower(); return any(h == s or h.endswith("." + s) for s in RECORD_SITES)


def main():
    BASE, ADD, OUT, SUM = sys.argv[1:5]
    EXTRA = {}
    if len(sys.argv) > 5:
        with open(sys.argv[5], encoding="utf-8") as f_:
            for l in f_:
                e = json.loads(l); EXTRA[e["url"]] = set(e["add_cves"])
    applied = 0
    add = {}
    with gzpipe.open_read(ADD) as fa:
        for l in fa:
            r = json.loads(l)
            if not record_site(r):
                add[r["url"]] = r
    seen = set(); rep = 0; n = 0; dropped = 0; fast = 0
    try:
        STORE = not OUT.endswith((".gz", ".zst"))  # r3
        with gzpipe.open_read(BASE, errors="replace") as fi, (linestore.Writer(OUT) if STORE else gzpipe.open_write(OUT + ".tmp", level=3)) as fo:
            for l in fi:
                n += 1; m = PREFIX.match(l)
                if m and m.group(1) not in add and m.group(1) not in EXTRA:
                    if record_host(m.group(2)):
                        dropped += 1; continue
                    fo.write(l if l.endswith("\n") else l + "\n"); fast += 1; continue
                r = json.loads(l)
                if record_site(r):
                    dropped += 1; continue
                a = add.get(r["url"])
                if a:
                    r["blocks"], r["fix"] = a["blocks"], a["fix"]; r.pop("error", None); r.setdefault("host", a["host"]); r.setdefault("stage", a["stage"]); r["cves"] = sorted(set(r.get("cves") or []) | set(a["cves"])); seen.add(r["url"]); rep += 1
                if r["url"] in EXTRA:
                    r["cves"] = sorted(set(r.get("cves") or []) | EXTRA[r["url"]]); applied += 1
                fo.write(json.dumps(r, ensure_ascii=False) + "\n")
            app = 0
            for u, a in add.items():
                if u not in seen:
                    if u in EXTRA:
                        a["cves"] = sorted(set(a.get("cves") or []) | EXTRA[u]); applied += 1
                    fo.write(json.dumps(a, ensure_ascii=False) + "\n"); app += 1
        if not STORE:
            os.replace(OUT + ".tmp", OUT)
    finally:
        if os.path.exists(OUT + ".tmp"): os.remove(OUT + ".tmp")
    with open(os.path.abspath(__file__), "rb") as f_:
        own = hashlib.sha256(f_.read()).hexdigest()
    res = {"script_sha256": own, "base_docs": n, "refetched_docs": len(add), "replaced": rep, "appended": app, "dropped_record_site": dropped, "cve_extra_urls": len(EXTRA), "cve_extra_applied": applied}
    with open(SUM, "w") as f_:
        json.dump(res, f_, indent=1)
    print(json.dumps(dict(res, copied_without_parse=fast)))


if __name__ == "__main__":
    main()
