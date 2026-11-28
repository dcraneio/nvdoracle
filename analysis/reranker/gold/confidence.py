"""Whole-vector and per-metric confidence for the served vectors (2026-10-25; one module in the gold package).

Rules:
  per-metric confidence  pm-r1's binary probability that the served value is NVD's (pm_rows.save_rows rows, pb),
                         pm-r1's own probability for the served value
  whole-vector           the gold reranker's raw confidence for its pick x the product of the eight per-metric confidences
  lines                  95% lines per family x publication era (common.ERAS), a segment with fewer than MIN_SEGMENT out-of-fold CVEs
                         using its family's line, a family not seen out of fold the global line (the 10-10 FE scheme),
                         for the per-metric and the whole-vector confidence, coverage cost accepted
  p_exact                the whole-vector confidence mapped to the out-of-fold exact rate (isotonic, non-decreasing), per segment with
                         the lines' fallbacks; the calibrated per-CVE whole-vector probability (2026-10-25; isotonic and
                         the segment scheme are Defaults)
The served vector out of fold is rebuilt with the arbitration rule (pm-r1 overrides gold's value where it differs and its confidence is
>= X, default 0.7, pm_serve.py arb). A line is common.line95 (largest top-confidence prefix with accuracy >= 0.95).

  fit    OOF_COMPOSED PM_OOF_CVES PM_ROWS_OOF OUT_JSON [X]  lines from the out-of-fold files (chain.sh compose_oof, pm_rerank.py)
  apply  SERVE_DIR LINES_JSON                                score.sh's last stage: reads SERVE_DIR/arb_cves.jsonl.gz and pm_rows.npz,
                                                             writes SERVE_DIR/conf_cves.jsonl.gz (per CVE: id, vector, family, era,
                                                             whole_conf, p_exact, answered_95, metric_prob, metric_answered_95) and
                                                             conf.json (counts; precision on answered and p_exact against the exact
                                                             rate, overall and by p_exact decile, when every CVE has an NVD vector)
Usage: python analysis/reranker/gold/confidence.py fit|apply ..."""
import gzip, json, sys

import numpy as np
from sklearn.isotonic import IsotonicRegression

from analysis.reranker.gold.common import M, by_id, era_of, line95, log, sha256_file, vd

MIN_SEGMENT = 1000


def segment(fam, published):
    return fam + "|" + era_of(str(published)[:4])


def value_probs(rows_npz):
    """(CVE id, metric index, value) -> pm-r1's binary probability"""
    z = np.load(rows_npz, allow_pickle=True); ids = [str(x) for x in z["ids"]]
    return {(ids[g], int(mi), str(v)): float(pb) for g, mi, v, pb in zip(z["g"], z["mi"], z["val"], z["pb"])}


def lines_for(score, ok, fam, seg):
    gl = float(line95(score, ok)); fl = {f: float(line95(score[fam == f], ok[fam == f])) for f in np.unique(fam)}
    sl = {s: float(line95(score[seg == s], ok[seg == s])) for s in np.unique(seg) if (seg == s).sum() >= MIN_SEGMENT}
    return {"global": gl, "family": fl, "segment": sl}


def line_of(lines, fam, seg):
    return lines["segment"].get(seg, lines["family"].get(fam, lines["global"]))


def iso(score, ok):
    """isotonic map score -> exact rate as its breakpoints (x, y); np.interp between them, clipped at the ends"""
    r = IsotonicRegression(out_of_bounds="clip").fit(score, ok.astype(float))
    return {"x": [float(v) for v in r.X_thresholds_], "y": [float(v) for v in r.y_thresholds_]}


def calib_for(score, ok, fam, seg):
    return {"global": iso(score, ok), "family": {f: iso(score[fam == f], ok[fam == f]) for f in np.unique(fam)},
            "segment": {s: iso(score[seg == s], ok[seg == s]) for s in np.unique(seg) if (seg == s).sum() >= MIN_SEGMENT}}


def p_of(cal, fam, seg, score):
    c = line_of(cal, fam, seg); return float(np.interp(score, c["x"], c["y"]))


def fit(argv):
    oof_path, pm_path, rows_path, out = argv[:4]; X = float(argv[4]) if len(argv) > 4 else 0.7
    og, pm = by_id(oof_path), by_id(pm_path); P = value_probs(rows_path); ids = sorted(c for c in og if c in pm); n = len(ids)
    conf = np.zeros((n, len(M))); ok = np.zeros((n, len(M)), bool); fam = np.empty(n, object); seg = np.empty(n, object); raw = np.zeros(n)
    for k, c in enumerate(ids):
        g, nv = vd(og[c]["pick"]), vd(og[c]["nvd"]); pk, pc = pm[c]["pick"], pm[c]["conf"]
        for j, m in enumerate(M):
            s = pk[m] if (pk[m] != g[j] and pc[m] >= X) else g[j]; conf[k, j] = P[(c, j, s)]; ok[k, j] = s == nv[j]
        raw[k] = float(og[c]["raw"]); fam[k] = og[c]["family"]; seg[k] = segment(og[c]["family"], og[c]["published"])
    whole = raw * conf.prod(1); exact = ok.all(1); fam = fam.astype(str); seg = seg.astype(str)
    res = {"module": "analysis/reranker/gold/confidence.py", "x": X, "min_segment": MIN_SEGMENT, "oof_cves": n,
           "lines": {"whole": lines_for(whole, exact, fam, seg), **{m: lines_for(conf[:, j], ok[:, j], fam, seg) for j, m in enumerate(M)}},
           "calibration": {"whole": calib_for(whole, exact, fam, seg)},
           "inputs": {p: sha256_file(p) for p in (oof_path, pm_path, rows_path)}}
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    log("lines written:", out, "| whole-vector segments with their own line", len(res["lines"]["whole"]["segment"]))


def apply(argv):
    sd, lines_path = argv[:2]
    with open(lines_path) as f:
        LJ = json.load(f)
    L, CW = LJ["lines"], LJ["calibration"]["whole"]; pe, ex = [], []
    arb = by_id(sd + "/arb_cves.jsonl.gz"); P = value_probs(sd + "/pm_rows.npz")
    cnt = {"cves": 0, "whole": [0, 0], **{m: [0, 0] for m in M}}; known = 0
    with gzip.open(sd + "/conf_cves.jsonl.gz", "wt") as fo:
        for c in sorted(arb):
            r = arb[c]; sv = vd(r["pick"]); f = r["family"]; s = segment(f, r["published"]); nv = vd(r["nvd"]) if r.get("nvd") else None
            mp = {m: P[(c, j, sv[j])] for j, m in enumerate(M)}; wc = float(r["raw"]) * float(np.prod(list(mp.values())))
            wa = wc >= line_of(L["whole"], f, s); ma = {m: mp[m] >= line_of(L[m], f, s) for m in M}; px = p_of(CW, f, s, wc)
            fo.write(json.dumps({"id": c, "vector": r["pick"], "family": f, "era": s.split("|")[1], "whole_conf": wc, "p_exact": px, "answered_95": bool(wa),
                                 "metric_prob": mp, "metric_answered_95": {m: bool(v) for m, v in ma.items()}}) + "\n")
            cnt["cves"] += 1; known += nv is not None; cnt["whole"][0] += wa
            if nv: cnt["whole"][1] += wa and nv == sv; pe.append(px); ex.append(nv == sv)
            for j, m in enumerate(M):
                cnt[m][0] += ma[m]
                if nv: cnt[m][1] += ma[m] and nv[j] == sv[j]
    N = cnt["cves"]; full = known == N
    def rep(a): return {"answered": a[0], "answered_pct": round(100 * a[0] / N, 2), "precision_pct": round(100 * a[1] / a[0], 2) if (full and a[0]) else None}
    res = {"lines_json": lines_path, "lines_sha256": sha256_file(lines_path), "cves": N, "nvd_known": known, "whole": rep(cnt["whole"]), "per_metric": {m: rep(cnt[m]) for m in M}}
    if full and N:
        pe, ex = np.array(pe), np.array(ex, float); dec = np.array_split(np.argsort(pe, kind="stable"), 10)
        res["p_exact"] = {"mean_p_exact_pct": round(100 * float(pe.mean()), 2), "exact_pct": round(100 * float(ex.mean()), 2),
                          "brier": round(float(((pe - ex) ** 2).mean()), 4),
                          "deciles": [{"cves": len(d), "p_lo": round(float(pe[d].min()), 4), "p_hi": round(float(pe[d].max()), 4),
                                       "mean_p_exact_pct": round(100 * float(pe[d].mean()), 2), "exact_pct": round(100 * float(ex[d].mean()), 2)} for d in dec]}
    with open(sd + "/conf.json", "w") as f:
        json.dump(res, f, indent=1)
    log("confidence:", json.dumps({"whole": res["whole"]}))


if __name__ == "__main__":
    {"fit": fit, "apply": apply}[sys.argv[1]](sys.argv[2:])
