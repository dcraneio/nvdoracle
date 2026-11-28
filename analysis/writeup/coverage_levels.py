#!/usr/bin/env python3
"""Coverage at several accuracy levels on the risk-coverage curves of analysis/risk_coverage.py (CPU, read-only on inputs).

Same inputs, populations, scores and curve construction as analysis/risk_coverage.py (its functions are imported, not copied); this
adds coverage at selective accuracy >= 0.85, 0.90, 0.95, 0.98 and 0.99 for the whole vector (p_exact) and each metric, read from the
full distinct-score curve (not the 400-point curves.json). The inputs must be the files that risk_coverage.json hashes; the run stops if
any differs, and it checks its 0.90 and 0.95 coverages against risk_coverage.json.
Usage: coverage_levels.py OOF_COMPOSED PM_OOF_CVES PM_ROWS_OOF LINES_JSON SERVE2026_DIR RISK_COVERAGE_JSON OUT_JSON"""
import json, os, sys, time

import numpy as np

from analysis.reranker.gold.common import M
from analysis.risk_coverage import cov_at, curve, oof_rows, sha, test_rows

LEVELS = (0.85, 0.90, 0.95, 0.98, 0.99)


def main(argv):
    oof_path, pm_path, rows_path, lines_path, sd, ref_path, out_path = argv[:7]
    t0 = time.time(); ref = json.load(open(ref_path, encoding="utf-8"))
    paths = (oof_path, pm_path, rows_path, lines_path, os.path.join(sd, "arb_cves.jsonl.gz"), os.path.join(sd, "conf_cves.jsonl.gz"))
    pinned = {os.path.basename(k): v for k, v in ref["inputs"].items()}
    got = {os.path.basename(p): sha(p) for p in paths}
    bad = [n for n in got if pinned.get(n) != got[n]]
    if bad:
        raise SystemExit(f"inputs differ from those risk_coverage.json hashes: {bad}")
    oof = oof_rows(oof_path, pm_path, rows_path, lines_path); test = test_rows(sd)
    pops = {"training": oof, "scored_2025": [r for r in oof if r["year"] == "2025"], "test_2026": test}
    res = {"script": "analysis/writeup/coverage_levels.py", "script_sha256": sha(__file__), "inputs_sha256": got,
           "levels": list(LEVELS), "populations": {}, "check_vs_risk_coverage": {}}
    mism = []
    for pn, rows in pops.items():
        R = {}
        for tgt in ["whole p_exact"] + list(M):
            if tgt == "whole p_exact":
                score = np.array([r["p_exact"] for r in rows], float); ok = np.array([all(r["ok"].values()) for r in rows])
            else:
                score = np.array([r["metric_prob"][tgt] for r in rows], float); ok = np.array([r["ok"][tgt] for r in rows])
            c, r, _ = curve(score, ok)
            R[tgt] = {"n": int(len(ok)), **{f"coverage_at_acc_{int(round(100 * a))}_pct": round(100 * cov_at(c, r, a), 4) for a in LEVELS}}
            for a in (90, 95):
                k = f"coverage_at_acc_{a}_pct"
                if R[tgt][k] != ref["populations"][pn][tgt][k]:
                    mism.append(f"{pn}/{tgt}/{k}: {R[tgt][k]} vs {ref['populations'][pn][tgt][k]}")
        res["populations"][pn] = R
    res["check_vs_risk_coverage"] = {"pass": not mism, "mismatches": mism}
    res["seconds"] = round(time.time() - t0, 2)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, indent=1)
    for pn, R in res["populations"].items():
        for t, v in R.items():
            print(pn, "%-14s" % t, "  ".join(f"{int(round(100 * a))}%: {v[f'coverage_at_acc_{int(round(100 * a))}_pct']:8.4f}" for a in LEVELS))
    print("check vs risk_coverage.json:", "PASS" if not mism else f"FAIL {mism}")
    if mism:
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
