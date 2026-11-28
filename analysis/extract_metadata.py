#!/usr/bin/env python3
"""Per-CVE metadata for result breakdowns (not a model input).

Usage: python3 analysis/extract_metadata.py <pull_dir> <labels.jsonl.gz> <out.jsonl.gz>

For every CVE in the labels file: the filing organization (sourceIdentifier) and CWE ids,
split into NVD-assigned and CNA-assigned. Writes out.jsonl.gz and out.meta.json (counts,
input hashes, this script's hash).
"""
import gzip, hashlib, json, os, sys

pull, lab, out = sys.argv[1:4]
want = {json.loads(l)["id"] for l in gzip.open(lab, "rt", encoding="utf-8")}
man_raw = open(os.path.join(pull, "manifest.json"), "rb").read(); man = json.loads(man_raw)
n = 0
with gzip.open(out + ".part", "wt", encoding="utf-8") as w:
    for f in man["files"]:
        d = json.loads(gzip.decompress(open(os.path.join(pull, f["file"]), "rb").read()))
        for v in d["vulnerabilities"]:
            c = v["cve"]
            if c["id"] not in want:
                continue
            cwe_nvd, cwe_cna = set(), set()
            for wk in c.get("weaknesses", []):
                ids = {x["value"] for x in wk.get("description", []) if x.get("lang") == "en"}
                (cwe_nvd if wk.get("source") == "nvd@nist.gov" else cwe_cna).update(ids)
            w.write(json.dumps({"id": c["id"], "source": c.get("sourceIdentifier"),
                                "cwe_nvd": sorted(cwe_nvd), "cwe_cna": sorted(cwe_cna)}) + "\n"); n += 1
os.replace(out + ".part", out)
meta = {"input_manifest_sha256": hashlib.sha256(man_raw).hexdigest(),
        "labels_sha256": hashlib.sha256(open(lab, "rb").read()).hexdigest(),
        "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
        "output_sha256": hashlib.sha256(open(out, "rb").read()).hexdigest(), "records": n, "labels": len(want)}
json.dump(meta, open(out + ".meta.json", "w", encoding="utf-8"), indent=1); print(json.dumps(meta, indent=1))
