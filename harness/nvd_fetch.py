#!/usr/bin/env python3
"""Pull the full NVD CVE record set through the NVD CVE API 2.0, keyed.

Usage:
  python3 harness/nvd_fetch.py fetch  <out_dir>   # resumable; run until it exits 0
  python3 harness/nvd_fetch.py verify <out_dir>   # hashes, counts, completeness -> manifest.json

Key: the NVD_API_KEY environment variable, else the file named by NVD_ENV (a line NVD_API_KEY=...)
(the parent of this repository), line NVD_API_KEY=... . The script refuses to run
without a key. The key is never logged or written.

fetch stores every API page as returned (gzip), one file per startIndex, so the raw
response is the record of what NVD served. Existing pages are skipped, which makes the
pull resumable. DEADLINE (seconds, env) stops cleanly between pages and exits 3, so the
pull can run in bounded shell calls. Ctrl+C stops cleanly between pages and exits 130.
Every request is appended to fetch.log with time (UTC), startIndex, HTTP status,
records returned and totalResults.

Page ordering: NVD appends newly published CVEs at the end of the result order, so pages
already written stay valid while later pages extend; verify checks that every CVE id is
unique across pages and that the union covers the largest totalResults seen.
"""
import datetime, gzip, hashlib, json, os, signal, sys, time, urllib.error, urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PER = 2000                      # API maximum for this endpoint
MIN_INTERVAL = 0.7              # keyed limit is 50 requests / 30 s
BACKOFF = [6, 12, 24, 48, 96]   # on 403 / 429 / 5xx / network error
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
STOP = {"flag": False}


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def key():
    k = os.environ.get("NVD_API_KEY", "").strip()
    if k:
        return k
    path = os.environ.get("NVD_ENV")
    if path:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip().startswith("NVD_API_KEY="):
                    k = line.strip().split("=", 1)[1].strip()
                    if k:
                        return k
    raise SystemExit("NVD_API_KEY not set (environment, or a file named by NVD_ENV) -- refusing to pull without a key")


def log(out, msg):
    with open(os.path.join(out, "fetch.log"), "a", encoding="utf-8") as f:
        f.write("%s %s\n" % (utc(), msg))
    print(msg, flush=True)


def page_path(out, start):
    return os.path.join(out, "pages", "page_%07d.json.gz" % start)


def get(k, start, out):
    url = "%s?resultsPerPage=%d&startIndex=%d" % (API, PER, start)
    req = urllib.request.Request(url, headers={"apiKey": k, "User-Agent": "nvdoracle-research/0.1"})
    for attempt, wait in enumerate([0] + BACKOFF):
        if wait:
            time.sleep(wait)
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                body = r.read()
            d = json.loads(body)
            log(out, "start=%d status=200 records=%d total=%d attempt=%d" % (
                start, len(d.get("vulnerabilities", [])), d.get("totalResults", -1), attempt))
            return body, d
        except urllib.error.HTTPError as e:
            log(out, "start=%d status=%d attempt=%d" % (start, e.code, attempt))
            if e.code not in (403, 429) and e.code < 500:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as e:
            log(out, "start=%d error=%s attempt=%d" % (start, type(e).__name__, attempt))
        if STOP["flag"]:
            return None, None
    raise RuntimeError("page %d failed after %d attempts" % (start, len(BACKOFF) + 1))


def fetch(out):
    k = key()
    os.makedirs(os.path.join(out, "pages"), exist_ok=True)
    deadline = float(os.environ["DEADLINE"]) if os.environ.get("DEADLINE") else None
    t0 = time.monotonic()
    state_p = os.path.join(out, "state.json")
    total = json.load(open(state_p, encoding="utf-8"))["total"] if os.path.exists(state_p) else None
    start, last = 0, 0.0
    log(out, "fetch begin script_sha256=%s" % hashlib.sha256(open(__file__, "rb").read()).hexdigest())
    while total is None or start < total:
        if STOP["flag"]:
            log(out, "interrupted"); return 130
        if deadline and time.monotonic() - t0 > deadline:
            log(out, "deadline reached at start=%d" % start); return 3
        p = page_path(out, start)
        if os.path.exists(p):
            start += PER; continue
        wait = MIN_INTERVAL - (time.monotonic() - last)
        if wait > 0:
            time.sleep(wait)
        body, d = get(k, start, out)
        last = time.monotonic()
        if body is None:
            log(out, "interrupted"); return 130
        with gzip.open(p + ".part", "wb") as f:
            f.write(body)
        os.replace(p + ".part", p)
        total = max(total or 0, d["totalResults"])
        json.dump({"total": total, "updated_utc": utc()}, open(state_p, "w", encoding="utf-8"))
        start += PER
    log(out, "fetch complete total=%d" % total)
    return 0


def verify(out):
    pages = sorted(n for n in os.listdir(os.path.join(out, "pages")) if n.endswith(".json.gz"))
    ids, dup, totals, files = set(), 0, [], []
    status, v31_primary, v31_any, v40_any, v2_any = {}, 0, 0, 0, 0
    earliest, latest = None, None
    for n in pages:
        raw = open(os.path.join(out, "pages", n), "rb").read()
        d = json.loads(gzip.decompress(raw))
        totals.append(d["totalResults"])
        files.append({"file": "pages/" + n, "sha256": hashlib.sha256(raw).hexdigest(),
                      "records": len(d["vulnerabilities"]), "timestamp": d.get("timestamp")})
        for v in d["vulnerabilities"]:
            c = v["cve"]
            if c["id"] in ids:
                dup += 1
            ids.add(c["id"])
            status[c.get("vulnStatus")] = status.get(c.get("vulnStatus"), 0) + 1
            m = c.get("metrics", {})
            v31 = m.get("cvssMetricV31", [])
            v31_any += bool(v31)
            v31_primary += any(x.get("source") == "nvd@nist.gov" for x in v31)
            v40_any += bool(m.get("cvssMetricV40"))
            v2_any += bool(m.get("cvssMetricV2"))
            pub = c.get("published")
            earliest = min(earliest or pub, pub); latest = max(latest or pub, pub)
    res = {"generated_utc": utc(),
           "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
           "api": API, "results_per_page": PER, "pages": len(pages),
           "unique_cves": len(ids), "duplicate_ids": dup,
           "max_totalResults": max(totals) if totals else 0,
           "complete": bool(totals) and len(ids) >= max(totals) and dup == 0,
           "published_range": [earliest, latest], "vulnStatus": status,
           "with_cvss_v31_any_source": v31_any, "with_cvss_v31_from_nvd": v31_primary,
           "with_cvss_v40_any_source": v40_any, "with_cvss_v2_any_source": v2_any,
           "files": files}
    json.dump(res, open(os.path.join(out, "manifest.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != "files"}, indent=1))
    return 0 if res["complete"] else 4


def main():
    signal.signal(signal.SIGINT, lambda *a: STOP.__setitem__("flag", True))
    if len(sys.argv) != 3 or sys.argv[1] not in ("fetch", "verify"):
        raise SystemExit(__doc__)
    sys.exit(fetch(sys.argv[2]) if sys.argv[1] == "fetch" else verify(sys.argv[2]))


if __name__ == "__main__":
    main()
