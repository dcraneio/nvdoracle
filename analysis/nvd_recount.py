"""Recount of NVD CVE state since the 2026-09-26 pull (run 2026-11-21; results/writeup-sources/nvd_recount_20261121.json). Stdlib only.

Status per CVE, same rule as analysis/reranker/gold/unscored.py: rejected = vulnStatus Rejected; scored = a metrics.cvssMetricV31
entry from nvd@nist.gov; unscored = neither. Frozen state from the pull's pages; current state from every CVE NVD lists as modified
since the pull started (lastModStartDate = PULL_START, paged at 2000, pages cached under pages/). A CVE not modified since the pull
keeps its frozen state.
Usage: NVD_ENV=<file with NVD_API_KEY=...> python3 recount.py PULL_DIR OUT_DIR"""
import datetime, glob, gzip, json, os, signal, sys, time, urllib.error, urllib.parse, urllib.request

NVD = "nvd@nist.gov"
PULL_START = "2026-09-26T15:48:00.000Z"  # first page timestamp of the frozen pull is 15:48:40 UTC; end 15:55:06 UTC
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def key():
    k = os.environ.get("NVD_API_KEY")
    if not k and os.environ.get("NVD_ENV"):
        for l in open(os.environ["NVD_ENV"], encoding="utf-8"):
            if l.startswith("NVD_API_KEY="):
                k = l.split("=", 1)[1].strip()
    if not k:
        raise SystemExit("no NVD key -- refusing to pull without one")
    return k


def state(c):
    if c.get("vulnStatus") == "Rejected":
        return "rejected", None
    v = [x["cvssData"]["vectorString"] for x in c.get("metrics", {}).get("cvssMetricV31", []) if x.get("source") == NVD]
    return ("scored", v[0]) if v else ("unscored", None)


def log(out, msg):
    line = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + " " + msg
    print(line, flush=True)
    with open(out + "/recount.log", "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _deadline(signum, frame):
    raise TimeoutError("request exceeded 150 s")


def main(pull, out):
    signal.signal(signal.SIGALRM, _deadline)
    k = key(); t0 = time.time()
    frozen = {}
    for p in sorted(glob.glob(pull + "/pages/*.json.gz")):
        with gzip.open(p, "rt", encoding="utf-8") as f:
            for v in json.load(f)["vulnerabilities"]:
                c = v["cve"]; frozen[c["id"]] = (state(c), c.get("published"))
    fc = {s: sum(1 for (st, _), _ in frozen.values() if st == s) for s in ("scored", "rejected", "unscored")}
    log(out, f"frozen pull: {len(frozen)} CVEs {fc}")
    wf = out + "/window_end.txt"  # fixed window end, so a resumed run pages the same result set as its cached pages
    if not os.path.exists(wf):
        with open(wf, "w", encoding="utf-8") as f:
            f.write(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"))
    end = open(wf, encoding="utf-8").read().strip()
    current, start, total = {}, 0, None
    while total is None or start < total:
        cache = f"{out}/pages2/page_{start:07d}.json.gz"
        if os.path.exists(cache):
            with gzip.open(cache, "rt", encoding="utf-8") as f:
                d = json.load(f)
        else:
            q = urllib.parse.urlencode({"lastModStartDate": PULL_START, "lastModEndDate": end, "startIndex": start, "resultsPerPage": 2000})
            for attempt in range(6):
                try:
                    signal.alarm(150)  # whole-request deadline: a stalled response body is not caught by the socket timeout
                    req = urllib.request.Request(f"{API}?{q}", headers={"apiKey": k, "User-Agent": "nvdoracle-research/0.1"})
                    with urllib.request.urlopen(req, timeout=120) as r:
                        d = json.load(r)
                    signal.alarm(0); break
                except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as e:
                    signal.alarm(0)
                    log(out, f"start {start} attempt {attempt}: {e}"); time.sleep(6 * (attempt + 1))
            else:
                raise SystemExit(f"page {start} failed")
            with gzip.open(cache, "wt", encoding="utf-8") as f:
                json.dump(d, f)
            time.sleep(0.7)
        total = d["totalResults"]
        for v in d["vulnerabilities"]:
            c = v["cve"]; current[c["id"]] = (state(c), c.get("published"))
        start += d["resultsPerPage"]
        log(out, f"modified since pull: {min(start, total)}/{total}")
    tr = {}
    for cid, ((st, vec), pub) in current.items():
        if cid in frozen:
            (fst, fvec), _ = frozen[cid]
            key_ = f"{fst}->{st}" + ("|nvd_vector_changed" if fst == st == "scored" and fvec != vec else "")
        else:
            key_ = f"new->{st}"
        tr[key_] = tr.get(key_, 0) + 1
    now = dict(fc)
    for t, n in tr.items():
        a, b = t.split("|")[0].split("->")
        if a != "new":
            now[a] -= n
        now[b] += n
    res = {"pull": pull, "pull_start_utc": PULL_START, "window_end_utc": end, "frozen": fc, "frozen_total": len(frozen),
           "modified_since_pull": total, "transitions": dict(sorted(tr.items())), "current": now, "current_total": sum(now.values()),
           "seconds": round(time.time() - t0, 1)}
    with open(out + "/result.json", "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    log(out, json.dumps(res))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
