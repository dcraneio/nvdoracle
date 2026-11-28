#!/usr/bin/env python3
"""Risk-coverage curves and their areas for the served output (2026-10-26; read-only on inputs, CPU).

Populations: all training CVEs out of fold, the 2025-scored subset, and the 2026 test set. Targets: the whole vector (exact) and each of
the eight metrics. Scores: whole vector p_exact (calibrated, primary) and whole_conf (composed raw confidence); per metric the per-metric
reranker's probability for the served value (metric_prob). Out of fold the served vector and confidences are rebuilt exactly as
analysis/reranker/gold/confidence.py fit does (same functions); p_exact out of fold is in sample (its calibration was fit on these rows).

Definitions (Geifman & El-Yaniv 2017; Traub et al. 2024): CVEs sorted by score, highest first; at each distinct score the CVEs at or above
it are accepted. Coverage c = accepted / N; selective risk r = errors among accepted / accepted; generalized risk g = errors among
accepted / N. AURC = area under (c, r), AUGRC = area under (c, g), both by the trapezoid rule over the distinct-score points, with (0, 0)
as the first point for g and the first group's risk held flat from c = 0 for r. Ties share one point. Oracle = the same areas with every
right CVE ranked above every wrong one (distinct scores); random = a score unrelated to correctness (AURC = error rate, AUGRC = error rate / 2).
Gap closed = (random - area) / (random - oracle): 0 for a score unrelated to correctness, 1 for a perfect ranking.
Also: coverage at selective accuracy >= 0.95 and >= 0.90 (largest accepted prefix at a distinct score).
Outputs: OUT_DIR/risk_coverage.json (all areas and coverages), OUT_DIR/curves.json (each curve at up to 400 points), one SVG per population
(the 8 metrics, selective risk vs coverage) and whole_vector.svg (the whole vector, three populations).
Usage: risk_coverage.py OOF_COMPOSED PM_OOF_CVES PM_ROWS_OOF LINES_JSON SERVE2026_DIR OUT_DIR"""
import gzip, hashlib, json, os, sys

import numpy as np

from analysis.reranker.gold.common import M, by_id, vd
from analysis.reranker.gold.confidence import value_probs, segment, p_of


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def curve(score, ok):
    """distinct-score points (coverage, selective risk, generalized risk), highest score first"""
    o = np.argsort(-score, kind="stable"); s = score[o]; e = (~ok[o]).astype(np.int64); n = len(s)
    ends = np.flatnonzero(np.r_[s[1:] != s[:-1], True]) + 1          # prefix lengths at the end of each tie group
    ce = np.cumsum(e)[ends - 1]
    return ends / n, ce / ends, ce / n


def areas(c, r, g):
    aurc = c[0] * r[0] + float(np.trapezoid(r, c))
    augrc = float(np.trapezoid(np.r_[0.0, g], np.r_[0.0, c]))
    return aurc, augrc


def cov_at(c, r, acc):
    ok = np.flatnonzero(1 - r >= acc)
    return float(c[ok[-1]]) if len(ok) else 0.0


def summarize(score, ok):
    c, r, g = curve(score, ok); aurc, augrc = areas(c, r, g)
    n = len(ok); osc = ok.astype(float) * n + (n - np.arange(n)) / n    # distinct scores: every right CVE above every wrong one
    oc, orr, og = curve(osc, ok); oaurc, oaugrc = areas(oc, orr, og)
    err = float(1 - ok.mean())
    res = {"n": int(len(ok)), "accuracy_pct": round(100 * float(ok.mean()), 4), "AURC": round(float(aurc), 6), "AUGRC": round(float(augrc), 6),
           "AURC_oracle": round(float(oaurc), 6), "AUGRC_oracle": round(float(oaugrc), 6), "AURC_random": round(err, 6), "AUGRC_random": round(err / 2, 6),
           "eAURC": round(float(aurc - oaurc), 6),
           "AURC_gap_closed": round(float((err - aurc) / (err - oaurc)), 4) if err > oaurc else None,
           "AUGRC_gap_closed": round(float((err / 2 - augrc) / (err / 2 - oaugrc)), 4) if err / 2 > oaugrc else None, "coverage_at_acc_95_pct": round(100 * cov_at(c, r, 0.95), 4),
           "coverage_at_acc_90_pct": round(100 * cov_at(c, r, 0.90), 4)}
    k = np.unique(np.linspace(0, len(c) - 1, min(400, len(c))).astype(int))
    return res, {"coverage": [round(float(x), 5) for x in c[k]], "selective_risk": [round(float(x), 5) for x in r[k]],
                 "generalized_risk": [round(float(x), 6) for x in g[k]]}


def oof_rows(oof_path, pm_path, rows_path, lines_path):
    LJ = json.load(open(lines_path)); X = LJ["x"]; CW = LJ["calibration"]["whole"]
    og, pm = by_id(oof_path), by_id(pm_path); P = value_probs(rows_path); ids = sorted(c for c in og if c in pm)
    out = []
    for c in ids:
        g, nv = vd(og[c]["pick"]), vd(og[c]["nvd"]); pk, pc = pm[c]["pick"], pm[c]["conf"]; mp, okm = {}, {}
        for j, m in enumerate(M):
            s = pk[m] if (pk[m] != g[j] and pc[m] >= X) else g[j]; mp[m] = P[(c, j, s)]; okm[m] = s == nv[j]
        f = og[c]["family"]; sg = segment(f, og[c]["published"]); wc = float(og[c]["raw"]) * float(np.prod(list(mp.values())))
        out.append({"id": c, "year": str(og[c]["era"]), "whole_conf": wc, "p_exact": p_of(CW, f, sg, wc), "metric_prob": mp, "ok": okm})
    return out


def test_rows(sd):
    arb = by_id(os.path.join(sd, "arb_cves.jsonl.gz")); out = []
    with gzip.open(os.path.join(sd, "conf_cves.jsonl.gz"), "rt") as f:
        for line in f:
            r = json.loads(line); a = arb[r["id"]]; sv, nv = vd(r["vector"]), vd(a["nvd"])
            out.append({"id": r["id"], "year": "2026", "whole_conf": r["whole_conf"], "p_exact": r["p_exact"], "metric_prob": r["metric_prob"],
                        "ok": {m: sv[j] == nv[j] for j, m in enumerate(M)}})
    return out


COLORS = {"whole": "#111111", "AV": "#1f77b4", "AC": "#aec7e8", "PR": "#d62728", "UI": "#9467bd", "S": "#c5b0d5", "C": "#ff7f0e",
          "I": "#2ca02c", "A": "#8c564b", "training": "#1f77b4", "scored_2025": "#2ca02c", "test_2026": "#d62728"}


def svg(path, title, series, ymax):
    W, H, L, R, T, B = 720, 440, 70, 150, 40, 50; pw, ph = W - L - R, H - T - B
    x = lambda v: L + v * pw; y = lambda v: T + ph - min(v, ymax) / ymax * ph
    p = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="sans-serif" font-size="12">',
         f'<rect width="{W}" height="{H}" fill="white"/>', f'<text x="{W/2}" y="22" text-anchor="middle" font-size="14">{title}</text>']
    for i in range(6):
        v = ymax * i / 5; p.append(f'<line x1="{L}" x2="{L+pw}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#ddd"/>')
        p.append(f'<text x="{L-6}" y="{y(v)+4:.1f}" text-anchor="end">{100*v:.0f}%</text>')
    for i in range(11):
        v = i / 10; p.append(f'<text x="{x(v):.1f}" y="{T+ph+18}" text-anchor="middle">{100*v:.0f}%</text>')
    p.append(f'<rect x="{L}" y="{T}" width="{pw}" height="{ph}" fill="none" stroke="#444"/>')
    p.append(f'<text x="{L+pw/2}" y="{H-8}" text-anchor="middle">coverage (share of CVEs answered)</text>')
    p.append(f'<text x="16" y="{T+ph/2}" text-anchor="middle" transform="rotate(-90 16 {T+ph/2})">selective risk (error among answered)</text>')
    for k, (name, cv) in enumerate(series):
        pts = " ".join(f"{x(a):.1f},{y(b):.1f}" for a, b in zip(cv["coverage"], cv["selective_risk"]))
        col = COLORS.get(name.split(" ")[0], "#000")
        p.append(f'<polyline fill="none" stroke="{col}" stroke-width="{2.2 if name.startswith("whole") else 1.4}" points="{pts}"/>')
        p.append(f'<line x1="{L+pw+12}" x2="{L+pw+32}" y1="{T+14+k*18}" y2="{T+14+k*18}" stroke="{col}" stroke-width="2"/>')
        p.append(f'<text x="{L+pw+38}" y="{T+18+k*18}">{name}</text>')
    p.append("</svg>")
    with open(path, "w") as f:
        f.write("\n".join(p))


def main(argv):
    oof_path, pm_path, rows_path, lines_path, sd, out = argv[:6]
    os.makedirs(out, exist_ok=True)
    oof = oof_rows(oof_path, pm_path, rows_path, lines_path); test = test_rows(sd)
    pops = {"training": oof, "scored_2025": [r for r in oof if r["year"] == "2025"], "test_2026": test}
    res = {"script": "analysis/risk_coverage.py", "script_sha256": sha(__file__), "definitions": __doc__.split("Definitions")[1].split("Outputs:")[0].strip(),
           "inputs": {p: sha(p) for p in (oof_path, pm_path, rows_path, lines_path, os.path.join(sd, "arb_cves.jsonl.gz"), os.path.join(sd, "conf_cves.jsonl.gz"))},
           "populations": {}}
    curves = {}
    for pn, rows in pops.items():
        R, C = {}, {}
        for tgt, sc in [("whole p_exact", "p_exact"), ("whole whole_conf", "whole_conf")] + [(m, m) for m in M]:
            if tgt.startswith("whole"):
                score = np.array([r[sc] for r in rows], float); ok = np.array([all(r["ok"].values()) for r in rows])
            else:
                score = np.array([r["metric_prob"][m] for r in rows for m in [tgt]], float); ok = np.array([r["ok"][tgt] for r in rows])
            R[tgt], C[tgt] = summarize(score, ok)
        res["populations"][pn] = R; curves[pn] = C
        svg(os.path.join(out, f"risk_coverage_{pn}.svg"), f"Risk-coverage per metric, {pn.replace('_', ' ')} ({len(rows):,} CVEs)",
            [(m, C[m]) for m in M], float(np.ceil(max(max(C[m]["selective_risk"]) for m in M) * 20) / 20))
    svg(os.path.join(out, "whole_vector.svg"), "Risk-coverage, whole vector (p_exact)",
        [(pn, curves[pn]["whole p_exact"]) for pn in pops], 0.6)
    json.dump(res, open(os.path.join(out, "risk_coverage.json"), "w"), indent=1)
    json.dump(curves, open(os.path.join(out, "curves.json"), "w"))
    for pn, R in res["populations"].items():
        print(pn, R["whole p_exact"]["n"])
        for t, v in R.items():
            print("  %-17s acc %8.4f  AURC %.6f (oracle %.6f, random %.6f, gap %.4f)  AUGRC %.6f (oracle %.6f, random %.6f, gap %.4f)  cov@95 %7.4f  cov@90 %7.4f" % (
                t, v["accuracy_pct"], v["AURC"], v["AURC_oracle"], v["AURC_random"], v["AURC_gap_closed"], v["AUGRC"], v["AUGRC_oracle"], v["AUGRC_random"],
                v["AUGRC_gap_closed"], v["coverage_at_acc_95_pct"], v["coverage_at_acc_90_pct"]))


if __name__ == "__main__":
    main(sys.argv[1:])
