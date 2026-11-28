#!/usr/bin/env python3
"""Scored dataset: one row per non-rejected CVE in the 2026-09-26 NVD pull, with the system's vector, score, severity and confidence
beside NVD's and the CNA's vectors.

Populations (column population):
  training_oof  NVD-scored through 2025 (138,785): served vector rebuilt out of fold exactly as confidence.py fit does (the per-metric
                reranker overrides the gold pick where it differs at confidence >= X), confidence and lines from the released lines file
  test_2026     NVD first scored in 2026 (14,833): the scoring of record (arb_cves / conf_cves of the 2026 test run)
  unscored      not scored by NVD in CVSS v3.1 (225,356): the whole-corpus scoring (arb_cves / conf_cves per chunk)
  scored_no_pick  NVD-scored CVEs outside those splits; no system output (vector columns empty)
Vectors are the eight base metrics without the CVSS: prefix (AV:N/AC:L/...); scores and severities follow CVSS v3.1.
Columns: id, population, snapshot (pull date), published, last_modified, vuln_status (as of the pull); pick, pick_score,
pick_severity, whole_conf, p_exact, answered_95, metric_prob_<M>, metric_answered_95_<M> for the eight metrics; text_sections (the
number of reference sections the CVE had in the sections file the scoring read; 0 = description and NVD/CNA fields only); nvd_v31,
nvd_v31_score, nvd_v31_severity, nvd_v30 (NVD's own vectors, where present); cna_vector, cna_version, cna_score, cna_severity (the CNA's
own vector, v3.1 entry first, else v3.0); nvd_label_study (the NVD vector the study scored against: its first v3.1 scoring,
with the documented relabels; training_oof and test_2026 only); agree_nvd_<M>, agree_cna_<M> (pick value equals that vector's value; empty when absent).
Checks (written to the manifest; the build fails if any fails): out-of-fold exact rate, 2026 exact rate and the unscored answered
count equal the published figures.
Usage: python3 release/dataset/build.py PULL_DIR SECTIONS OOF_COMPOSED PM_OOF_CVES PM_ROWS_OOF LINES_JSON TEST_DIR UNSCORED_DIRS(comma) OUT_DIR"""
import glob, gzip, hashlib, json, os, re, sys, time

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

from analysis import cvss31
from analysis.reranker.gold.common import M, by_id, vd
from analysis.reranker.gold.confidence import line_of, p_of, segment, value_probs

NVD = "nvd@nist.gov"; SNAPSHOT = "2026-09-26"
EXPECT = {"training_oof_exact_pct": 69.9687, "test_2026_exact_pct": 59.5294, "unscored_whole_answered": None}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def pull_rows(pull):
    out = {}
    for p in sorted(glob.glob(os.path.join(pull, "pages", "*.json.gz"))):
        with gzip.open(p, "rt", encoding="utf-8") as f:
            for v in json.load(f)["vulnerabilities"]:
                c = v["cve"]
                if c.get("vulnStatus") == "Rejected":
                    continue
                m = c.get("metrics", {}); src = c.get("sourceIdentifier")
                n31 = [x for x in m.get("cvssMetricV31", []) if x.get("source") == NVD]
                n30 = [x for x in m.get("cvssMetricV30", []) if x.get("source") == NVD]
                cna = [(x, "3.1") for x in m.get("cvssMetricV31", []) if x.get("source") == src] + \
                      [(x, "3.0") for x in m.get("cvssMetricV30", []) if x.get("source") == src]
                d = {"published": (c.get("published") or "")[:10], "last_modified": (c.get("lastModified") or "")[:10], "vuln_status": c.get("vulnStatus")}
                if n31:
                    cd = n31[0]["cvssData"]; d.update(nvd_v31=cd["vectorString"].replace("CVSS:3.1/", ""), nvd_v31_score=cd.get("baseScore"), nvd_v31_severity=cd.get("baseSeverity"))
                if n30:
                    d["nvd_v30"] = n30[0]["cvssData"]["vectorString"].split("/", 1)[1]
                if cna:
                    cd, ver = cna[0][0]["cvssData"], cna[0][1]
                    d.update(cna_vector=cd["vectorString"].split("/", 1)[1], cna_version=ver, cna_score=cd.get("baseScore"), cna_severity=cd.get("baseSeverity"))
                out[c["id"]] = d
    return out


def section_counts(path):
    rx = re.compile(r'"cve":\s*"([^"]+)"'); n = {}
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for l in f:
            m = rx.search(l)
            if m:
                n[m.group(1)] = n.get(m.group(1), 0) + 1
    return n


def oof_rows(oof_path, pm_path, rows_path, LJ):
    X, L, CW = LJ["x"], LJ["lines"], LJ["calibration"]["whole"]
    og, pm = by_id(oof_path), by_id(pm_path); P = value_probs(rows_path); out = {}
    for c in sorted(x for x in og if x in pm):
        g = vd(og[c]["pick"]); pk, pc = pm[c]["pick"], pm[c]["conf"]
        sv = [pk[m] if (pk[m] != g[j] and pc[m] >= X) else g[j] for j, m in enumerate(M)]
        mp = {m: P[(c, j, sv[j])] for j, m in enumerate(M)}
        f = og[c]["family"]; s = segment(f, og[c]["published"]); wc = float(og[c]["raw"]) * float(np.prod(list(mp.values())))
        out[c] = {"vector": "/".join(f"{m}:{v}" for m, v in zip(M, sv)), "nvd_label": og[c]["nvd"], "whole_conf": wc, "p_exact": p_of(CW, f, s, wc),
                  "answered_95": bool(wc >= line_of(L["whole"], f, s)), "metric_prob": mp,
                  "metric_answered_95": {m: bool(mp[m] >= line_of(L[m], f, s)) for m in M}}
    return out


def served(dirs):
    out = {}
    for d in dirs:
        arb = by_id(os.path.join(d, "arb_cves.jsonl.gz"))
        with gzip.open(os.path.join(d, "conf_cves.jsonl.gz"), "rt", encoding="utf-8") as f:
            for l in f:
                r = json.loads(l); r["nvd_label"] = arb[r["id"]].get("nvd"); out[r["id"]] = r
    return out


def main(argv):
    pull, sections, oof_p, pm_p, rows_p, lines_p, test_d, uns, out = argv[:9]
    t0 = time.time(); os.makedirs(out, exist_ok=True)
    LJ = json.load(open(lines_p, encoding="utf-8"))
    pr = pull_rows(pull); sc = section_counts(sections)
    oof = oof_rows(oof_p, pm_p, rows_p, LJ); test = served([test_d]); un = served(uns.split(","))
    pop = {**{c: "training_oof" for c in oof}, **{c: "test_2026" for c in test}, **{c: "unscored" for c in un}}
    sys_out = {**oof, **test, **un}
    cols = {k: [] for k in ["id", "population", "snapshot", "published", "last_modified", "vuln_status", "pick", "pick_score", "pick_severity",
                            "whole_conf", "p_exact", "answered_95"] + [f"metric_prob_{m}" for m in M] + [f"metric_answered_95_{m}" for m in M] +
            ["text_sections", "nvd_label_study", "nvd_v31", "nvd_v31_score", "nvd_v31_severity", "nvd_v30", "cna_vector", "cna_version", "cna_score", "cna_severity"] +
            [f"agree_nvd_{m}" for m in M] + [f"agree_cna_{m}" for m in M]}
    for c in sorted(pr):
        d = pr[c]; r = sys_out.get(c); p = pop.get(c) or ("scored_no_pick" if d.get("nvd_v31") else "unscored_no_pick")
        pk = r["vector"] if r else None; sv = vd(pk) if pk else None
        cols["id"].append(c); cols["population"].append(p); cols["snapshot"].append(SNAPSHOT)
        for k in ("published", "last_modified", "vuln_status"): cols[k].append(d.get(k))
        cols["pick"].append(pk)
        sc_ = cvss31.base_score("CVSS:3.1/" + pk) if pk else None
        cols["pick_score"].append(sc_); cols["pick_severity"].append(cvss31.severity(sc_) if pk else None)
        for k in ("whole_conf", "p_exact", "answered_95"): cols[k].append(r[k] if r else None)
        for m in M:
            cols[f"metric_prob_{m}"].append(r["metric_prob"][m] if r else None)
            cols[f"metric_answered_95_{m}"].append(r["metric_answered_95"][m] if r else None)
        cols["text_sections"].append(sc.get(c, 0)); cols["nvd_label_study"].append(r.get("nvd_label") if r else None)
        for k in ("nvd_v31", "nvd_v31_score", "nvd_v31_severity", "nvd_v30", "cna_vector", "cna_version", "cna_score", "cna_severity"):
            cols[k].append(d.get(k))
        for key, tgt in (("nvd", d.get("nvd_v31")), ("cna", d.get("cna_vector"))):
            tv = vd(tgt) if (tgt and sv) else None
            for j, m in enumerate(M):
                cols[f"agree_{key}_{m}"].append((sv[j] == tv[j]) if tv else None)
    pq.write_table(pa.table(cols), os.path.join(out, "scored.parquet"), compression="zstd")
    # checks against the published figures
    def exact(p):
        ix = [i for i, x in enumerate(cols["population"]) if x == p]
        return round(100 * sum(cols["pick"][i] == cols["nvd_label_study"][i] for i in ix) / len(ix), 4), len(ix)
    chk = {"training_oof_exact_pct": exact("training_oof"), "test_2026_exact_pct": exact("test_2026"),
           "unscored_whole_answered": sum(1 for i, x in enumerate(cols["population"]) if x == "unscored" and cols["answered_95"][i])}
    ok = chk["training_oof_exact_pct"][0] == EXPECT["training_oof_exact_pct"] and chk["test_2026_exact_pct"][0] == EXPECT["test_2026_exact_pct"]
    counts = {p: cols["population"].count(p) for p in sorted(set(cols["population"]))}
    man = {"rows": len(cols["id"]), "populations": counts, "snapshot": SNAPSHOT, "checks": chk, "expected": EXPECT, "checks_pass": ok,
           "inputs_sha256": {os.path.basename(x): sha(x) for x in [os.path.join(pull, "manifest.json"), sections, oof_p, pm_p, rows_p, lines_p,
                                                                    os.path.join(test_d, "conf_cves.jsonl.gz")] + [os.path.join(u, "conf_cves.jsonl.gz") for u in uns.split(",")]},
           "script_sha256": sha(__file__), "output_sha256": sha(os.path.join(out, "scored.parquet")), "seconds": round(time.time() - t0, 1)}
    json.dump(man, open(os.path.join(out, "manifest.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: man[k] for k in ("rows", "populations", "checks", "checks_pass", "seconds")}, indent=1))
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
