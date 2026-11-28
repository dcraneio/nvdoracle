"""Scoring inputs for the CVEs NVD has not scored with CVSS v3.1 (2026-10-26). Reads only the verified NVD pull (manifest complete; the 2026-09-26 pull the label files came from).

Unscored CVE: not Rejected, no metrics.cvssMetricV31 entry from nvd@nist.gov (the complement of analysis/extract_labels.py), with an
English description.
  label row   the label files' fields. desc: the current English description through harness/refs/cvss_scrub.STRIP_RULES (strip_cvss's
              five rules) then harness/cvss_leak.EXTRA_RULES, each match replaced by a space, whitespace collapsed -- the training
              description rule (check: reproduces every scored CVE whose training description is the current one). vector, score,
              severity, type: None. era: publication year (era_source published_fallback, the label files' fallback); desc_source
              current; the copy and revision flags None (not applicable). nvd_v30: NVD's own v3.0 vector where it has one.
  CNA row     cna-asof-nvd's fields with 'as of' = the pull (there is no NVD scoring time; Default): cna_asof = the vector of
              the CVE's own CNA (source == sourceIdentifier), v3.1 entry first, else v3.0; cisa_asof the same for CISA-ADP; 'set' None;
              nvd_first_31 None, so the scoring path's drift windows take the most recent decisions (serve.py drift_rows).
  build  PULL_DIR OUTDIR                         -> OUTDIR/labels-unscored.jsonl.gz, OUTDIR/cna-unscored.jsonl.gz, OUTDIR/build.json
  check  PULL_DIR SCORED_LABELS CNA_ASOF OUT_JSON -> the description rule against the scored training descriptions; current CNA and
                                                    CISA vectors against the as-of-scoring ones (where those exist)
Workers ignore SIGINT; the pool is torn down in finally.
Usage: python analysis/reranker/gold/unscored.py build|check ..."""
import collections, gzip, json, multiprocessing as mp, os, re, sys

from analysis.reranker.gold.common import elapsed, ignore_sigint, jsonl, log, sha256_file
from harness import cvss_leak
from harness.refs import cvss_scrub

NVD, CISA = "nvd@nist.gov", "134c704f-9b21-4f2e-91b3-4a467353bcc0"
STRIP = cvss_scrub.STRIP_RULES; EXTRA = cvss_leak.EXTRA_RULES; WS = re.compile(r"\s+")


def clean_desc(d):
    """(training description, names of strip rules that matched)"""
    hit = []
    for name, rx in STRIP:
        d, k = rx.subn(" ", d)
        if k:
            hit.append(name)
    for rx in EXTRA:
        d = rx.sub(" ", d)
    return WS.sub(" ", d).strip(), hit


def vec_of(m, pred):
    for key, ver in (("cvssMetricV31", "CVSS V3.1"), ("cvssMetricV30", "CVSS V3")):
        for x in m.get(key, []):
            if pred(x):
                return {"vector": x["cvssData"]["vectorString"].split("/", 1)[1], "ver": ver, "set": None, "source": x.get("source")}
    return None


def page(path):
    """per CVE of one pull page: (id, scored, rejected, label row or None, CNA row or None, en description or None)"""
    with gzip.open(path, "rt") as f:
        d = json.load(f)
    out = []
    for v in d["vulnerabilities"]:
        c = v["cve"]; m = c.get("metrics", {}); si = c.get("sourceIdentifier")
        scored = any(x.get("source") == NVD for x in m.get("cvssMetricV31", [])); rej = c.get("vulnStatus") == "Rejected"
        en = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), None)
        cna = {"id": c["id"], "split": "unscored", "nvd_first_31": None, "cna_asof": vec_of(m, lambda x: x.get("source") == si and si != NVD),
               "cisa_asof": vec_of(m, lambda x: x.get("source") == CISA)}
        lab = None
        if not scored and not rej and en is not None:
            desc, hit = clean_desc(en); v30 = vec_of(m, lambda x: x.get("source") == NVD)
            lab = {"id": c["id"], "published": c.get("published"), "lastModified": c.get("lastModified"), "vulnStatus": c.get("vulnStatus"),
                   "desc": desc, "vector": None, "score": None, "severity": None, "type": None,
                   "cna_v31": any(x.get("source") != NVD for x in m.get("cvssMetricV31", [])), "desc_source": "current", "desc_edit_class": None,
                   "cvss_stripped": hit, "era": (c.get("published") or "")[:4], "era_source": "published_fallback", "flag_copy_risk": None,
                   "flag_copy_cisa": None, "flag_copy_filer": None, "flag_nvd_revised": None, "nvd_v30": "CVSS:3.0/" + v30["vector"] if v30 and v30["ver"] == "CVSS V3" else None}
        out.append((c["id"], scored, rej, lab, cna if lab else (cna if scored else None), en))
    return out


def pages(pull):
    with open(os.path.join(pull, "manifest.json")) as f:
        man = json.load(f)
    if not man.get("complete"):
        raise SystemExit("pull not verified complete")
    files = [os.path.join(pull, x["file"]) for x in man["files"]]
    pool = mp.get_context("fork").Pool(min(16, os.cpu_count() or 4), initializer=ignore_sigint)
    try:
        for res in pool.imap(page, files):
            yield from res
        pool.close(); pool.join()
    finally:
        pool.terminate()


def build(argv):
    pull, out = argv[:2]; os.makedirs(out, exist_ok=True); n = collections.Counter()
    with gzip.open(os.path.join(out, "labels-unscored.jsonl.gz"), "wt") as fl, gzip.open(os.path.join(out, "cna-unscored.jsonl.gz"), "wt") as fc:
        for cid, scored, rej, lab, cna, en in pages(pull):
            n["cves"] += 1; n["scored"] += scored; n["rejected"] += rej and not scored
            if lab is None:
                n["no_en_description"] += (not scored and not rej and en is None); continue
            fl.write(json.dumps(lab) + "\n"); fc.write(json.dumps(cna) + "\n"); n["unscored"] += 1
            n["with_nvd_v30"] += lab["nvd_v30"] is not None; n["with_cna_vector"] += cna["cna_asof"] is not None
            n["with_cisa_vector"] += cna["cisa_asof"] is not None; n["desc_rule_hit"] += bool(lab["cvss_stripped"])
    res = {"module": "analysis/reranker/gold/unscored.py", "pull": pull, "pull_manifest_sha256": sha256_file(os.path.join(pull, "manifest.json")),
           "counts": dict(n), "outputs": {f: sha256_file(os.path.join(out, f)) for f in ("labels-unscored.jsonl.gz", "cna-unscored.jsonl.gz")}, "seconds": elapsed()}
    with open(os.path.join(out, "build.json"), "w") as f:
        json.dump(res, f, indent=1)
    log("built", json.dumps(res["counts"]))


def check(argv):
    pull, lab_path, asof_path, out = argv[:4]
    train = {r["id"]: r["desc"] for r in jsonl(lab_path) if r.get("desc_source") == "current"}; asof = {r["id"]: r for r in jsonl(asof_path)}
    n = collections.Counter(); diff = []
    for cid, scored, rej, lab, cna, en in pages(pull):
        if cid in train:
            d, _ = clean_desc(en); ok = d == train[cid]; n["desc_checked"] += 1; n["desc_equal"] += ok
            if not ok and len(diff) < 20:
                diff.append(cid)
        a = asof.get(cid)
        if a and cna:
            for k in ("cna_asof", "cisa_asof"):
                if a[k]:
                    n[k + "_present"] += 1; n[k + "_equal_now"] += bool(cna[k]) and cna[k]["vector"] == a[k]["vector"]
                else:
                    n[k + "_absent_then_present_now"] += cna[k] is not None
    res = {"module": "analysis/reranker/gold/unscored.py check", "inputs": {p: sha256_file(p) for p in (lab_path, asof_path)}, "counts": dict(n),
           "desc_differ_examples": diff, "seconds": elapsed()}
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    log("check", json.dumps(res["counts"]))


if __name__ == "__main__":
    {"build": build, "check": check}[sys.argv[1]](sys.argv[2:])
