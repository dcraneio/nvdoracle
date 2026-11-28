#!/usr/bin/env python3
"""Extract NVD-authored CVSS 3.1 labels from a verified NVD pull.

Usage: PYTHONPATH=<repo root> python3 analysis/extract_labels.py <pull_dir> <out_jsonl_gz>

Keeps every non-Rejected CVE whose metrics.cvssMetricV31 holds an entry with
source nvd@nist.gov. Per CVE: id, published, lastModified, vulnStatus, English
description, NVD vector, NVD baseScore, NVD baseSeverity, entry type, and whether a
non-NVD (CNA) 3.1 vector is also present. Reads only the pull; writes the jsonl.gz and
a sidecar <out>.meta.json with counts, input manifest hash and this script's hash.
"""
import gzip, hashlib, json, os, sys

from analysis.forkpool import fork_map  # repo root on PYTHONPATH

pull, out = sys.argv[1], sys.argv[2]
man_raw = open(os.path.join(pull, "manifest.json"), "rb").read()
man = json.loads(man_raw)
if not man.get("complete"):
    raise SystemExit("pull not verified complete")
KEYS = ["cves", "rejected", "nvd_v31", "nvd_v31_multiple_entries", "no_en_description", "nvd_v30_only", "cna_v31_also_present"]


def one(i):
    """Output lines and counts for pull file i (run in a worker process; files are merged in manifest order)."""
    n = dict.fromkeys(KEYS, 0); lines = []
    d = json.loads(gzip.decompress(open(os.path.join(pull, man["files"][i]["file"]), "rb").read()))
    for v in d["vulnerabilities"]:
        c = v["cve"]; n["cves"] += 1
        if c.get("vulnStatus") == "Rejected":
            n["rejected"] += 1; continue
        m = c.get("metrics", {})
        nvd = [x for x in m.get("cvssMetricV31", []) if x.get("source") == "nvd@nist.gov"]
        if not nvd:
            if any(x.get("source") == "nvd@nist.gov" for x in m.get("cvssMetricV30", [])):
                n["nvd_v30_only"] += 1
            continue
        if len(nvd) > 1:
            n["nvd_v31_multiple_entries"] += 1
        e = nvd[0]; cd = e["cvssData"]
        desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), None)
        if desc is None:
            n["no_en_description"] += 1; continue
        cna = any(x.get("source") != "nvd@nist.gov" for x in m.get("cvssMetricV31", []))
        n["cna_v31_also_present"] += cna; n["nvd_v31"] += 1
        lines.append(json.dumps({"id": c["id"], "published": c.get("published"), "lastModified": c.get("lastModified"),
                                 "vulnStatus": c.get("vulnStatus"), "desc": desc, "vector": cd["vectorString"],
                                 "score": cd["baseScore"], "severity": cd["baseSeverity"], "type": e.get("type"),
                                 "cna_v31": cna}) + "\n")
    return lines, n


n = dict.fromkeys(KEYS, 0)
os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
with gzip.open(out + ".part", "wt", encoding="utf-8") as w:
    for lines, k in fork_map(one, len(man["files"])):
        w.writelines(lines)
        for key in KEYS:
            n[key] += k[key]
os.replace(out + ".part", out)
meta = {"input_pull": pull, "input_manifest_sha256": hashlib.sha256(man_raw).hexdigest(),
        "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
        "output_sha256": hashlib.sha256(open(out, "rb").read()).hexdigest(), "counts": n}
json.dump(meta, open(out + ".meta.json", "w", encoding="utf-8"), indent=1)
print(json.dumps(meta, indent=1))
