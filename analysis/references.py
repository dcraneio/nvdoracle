#!/usr/bin/env python3
"""How much of the same-text vector disagreement could NVD's references explain?

Usage: PYTHONPATH=<repo root> python3 analysis/references.py <pull_dir> <labels.jsonl.gz> <out_dir>

Reads only local data: the reference URL lists NVD publishes with each CVE (from the pull)
and the labels file. Uses the level 1 (exact text) and level 2 (masked template) groups
from ceiling.py. For CVE pairs inside a group (all pairs, or PAIR_SAMPLE_PER_GROUP sampled
with ceiling.SEED for large groups), classifies each pair by:
  - same or different NVD vector,
  - identical or different reference URL sets (URLs normalized: scheme/host lowercased,
    fragment and trailing slash dropped),
  - whether either CVE has a reference whose URL names its own CVE id (a CVE-specific page).
Pairs that disagree while their references are identical cannot be explained by the
references NVD links; pairs that disagree with different references might be. The script
does not fetch any reference; it bounds what fetching could explain.
Also split by an umbrella-text flag (description starts "Multiple vulnerabilities" or
contains "aka '"), and writes sample pairs for inspection.
"""
import collections, gzip, itertools, json, os, random, re, sys
from urllib.parse import urlsplit, urlunsplit

from analysis import ceiling, cvss31  # repo root on PYTHONPATH
from analysis.forkpool import fork_map

UMBRELLA = re.compile(r"^\s*Multiple vulnerabilities|aka '", re.I)


def norm_url(u):
    p = urlsplit(u.strip())
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path.rstrip("/"), p.query, ""))


def refs(pull, ids):
    man = json.load(open(os.path.join(pull, "manifest.json"), encoding="utf-8"))
    def one(i):  # one pull file, in a worker process
        d = json.loads(gzip.decompress(open(os.path.join(pull, man["files"][i]["file"]), "rb").read())); o = {}
        for v in d["vulnerabilities"]:
            c = v["cve"]
            if c["id"] in ids:
                o[c["id"]] = sorted({norm_url(r["url"]) for r in c.get("references", [])})
        return o
    out = {}
    for o in fork_map(one, len(man["files"])):  # merged in manifest order, so a later file wins as before
        out.update(o)
    return out, ceiling.sha(os.path.join(pull, "manifest.json"))


def pairs_of(groups, rng):
    for g in groups.values():
        if len(g) < 2:
            continue
        n = len(g) * (len(g) - 1) // 2
        if n <= ceiling.PAIR_SAMPLE_PER_GROUP:
            yield from itertools.combinations(g, 2)
        else:
            for _ in range(ceiling.PAIR_SAMPLE_PER_GROUP):
                yield tuple(rng.sample(g, 2))


def own_ref(r, R):
    cid = r["id"].lower()
    return any(cid in u.lower() for u in R[r["id"]])


def analyze(groups, R, rng):
    cells = collections.Counter()
    metric_diff = collections.Counter()
    samples = []
    for a, b in pairs_of(groups, rng):
        agree = a["v"] == b["v"]
        same_refs = R[a["id"]] == R[b["id"]]
        umb = bool(UMBRELLA.search(a["desc"]))
        specific = own_ref(a, R) or own_ref(b, R)
        key = ("agree" if agree else "disagree", "identical_refs" if same_refs else "different_refs")
        cells[key] += 1
        cells[key + ("umbrella" if umb else "not_umbrella",)] += 1
        cells[key + ("cve_specific_ref" if specific else "no_cve_specific_ref",)] += 1
        if not agree and same_refs:
            for m in cvss31.METRICS:
                metric_diff[m] += a["m"][m] != b["m"][m]
            if len(samples) < 25:
                samples.append({"a": a["id"], "b": b["id"], "va": a["v"], "vb": b["v"],
                                "published": [a["published"][:10], b["published"][:10]],
                                "refs": R[a["id"]][:5], "desc": a["desc"][:300]})
    total = sum(v for k, v in cells.items() if len(k) == 2)
    dis = cells[("disagree", "identical_refs")] + cells[("disagree", "different_refs")]
    return {"pairs": total, "disagreeing_pairs": dis,
            "disagree_identical_refs": cells[("disagree", "identical_refs")],
            "disagree_different_refs": cells[("disagree", "different_refs")],
            "share_of_disagreement_refs_cannot_explain": round(cells[("disagree", "identical_refs")] / dis, 4) if dis else None,
            "pair_agreement_exact_vector": round(1 - dis / total, 4) if total else None,
            "pair_agreement_upper_bound_if_refs_explained_all_different_ref_disagreements":
                round(1 - cells[("disagree", "identical_refs")] / total, 4) if total else None,
            "agree_identical_refs": cells[("agree", "identical_refs")],
            "agree_different_refs": cells[("agree", "different_refs")],
            "cells": {"|".join(k): v for k, v in sorted(cells.items())},
            "metrics_differing_in_identical_ref_disagreements": dict(metric_diff)}, samples


def main():
    pull, inp, out = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(out, exist_ok=True)
    rows = ceiling.load(inp)
    g1, g2 = collections.defaultdict(list), collections.defaultdict(list)
    for r, m in zip(rows, ceiling.mask_many([r["desc"] for r in rows])):
        g1[ceiling.norm1(r["desc"])].append(r)
        g2[m].append(r)
    ids = {r["id"] for g in list(g1.values()) + list(g2.values()) if len(g) >= 2 for r in g}
    R, man_sha = refs(pull, ids)
    l1, s1 = analyze(g1, R, random.Random(ceiling.SEED))
    l2, s2 = analyze(g2, R, random.Random(ceiling.SEED))
    res = ceiling.header(inp) | {"script_sha256": ceiling.sha(__file__), "ceiling_sha256": ceiling.sha(ceiling.__file__),
                                 "pull_manifest_sha256": man_sha, "cves_in_groups": len(ids),
                                 "level1_exact_text": l1, "level2_masked_template": l2}
    json.dump(res, open(os.path.join(out, "references.json"), "w", encoding="utf-8"), indent=1)
    json.dump({"level1": s1, "level2": s2}, open(os.path.join(out, "references_samples.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
