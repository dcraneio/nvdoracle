#!/usr/bin/env python3
"""95% lines for the locked reranker by segment (source family x era), with fallback for small segments. 2026-10-10.
CPU; read-only on inputs.

Locked system per CVE (DECISIONS: reranker locked 2026-10-10): kernel CVEs from the specialized kernel expert (experts_spec_<tag>
per-CVE file: spec_ok, spec_raw), all others from the level-1 routed experts (experts_drift_l1_1000 per-CVE file: expert_ok, expert_raw).
Segments: family x era, era by publication year (ERAS). FE uses a segment's own line only if the segment has >= MIN_CELL CVEs in
the folds used to set it; otherwise the family's line. F uses the family's line always (exactly the locked reranker's lines).
FEE (adopted 2026-10-10) is FE except that a segment under MIN_CELL falls back to its ERA's line (all families in that era), not its
family's line.
Line (as in all locked numbers): for fold f, among the other folds' CVEs in the segment, the largest top-confidence prefix with
accuracy >= 0.95; applied to fold f. Variants: F = per-family lines; FE = per family x era, family fallback; FEE = per family x era, era fallback.
Reported: overall, by split, by era, by family x era (CVEs, answered, accuracy, which line was used), and segments under 0.95 / 0.945.
Writes OUT_JSON and OUT_JSON with _cves.jsonl.gz.
Usage: rerank_thresholds.py OUT_JSON LEVEL1_CVES SPEC_CVES GLOBAL_CVES [MIN_CELL]
"""
import collections, gzip, hashlib, json, sys
import numpy as np

OUT, L1, SPEC, GCVES = sys.argv[1:5]; MIN_CELL = int(sys.argv[5]) if len(sys.argv) > 5 else 1000
ERAS = [("<=2019", None, "2019"), ("2020-2022", "2020", "2022"), ("2023+", "2023", None)]


def era_of(y):
    return next(n for n, lo, hi in ERAS if (lo is None or y >= lo) and (hi is None or y <= hi))


def main():
    l1 = [json.loads(l) for l in gzip.open(L1, "rt")]
    sp = {r["id"]: r for r in (json.loads(l) for l in gzip.open(SPEC, "rt"))}
    split = {r["id"]: r["split"] for r in (json.loads(l) for l in gzip.open(GCVES, "rt"))}
    ids = [r["id"] for r in l1]; N = len(ids)
    fam = np.array([r["family"] for r in l1], dtype=object); fold = np.array([r["fold"] for r in l1])
    era = np.array([era_of(r["year"]) for r in l1], dtype=object)
    ok = np.array([sp[r["id"]]["spec_ok"] if r["family"] == "kernel" else r["expert_ok"] for r in l1])
    raw = np.array([sp[r["id"]]["spec_raw"] if r["family"] == "kernel" else r["expert_raw"] for r in l1])
    spl = np.array([split[c] for c in ids])

    def thr(scope, f):
        tr = scope & (fold != f)
        if tr.sum() < 1: return np.inf, 0
        o = np.argsort(-raw[tr], kind="stable"); c = ok[tr][o]; acc = np.cumsum(c) / np.arange(1, len(c) + 1); w = np.where(acc >= 0.95)[0]
        return (raw[tr][o][w[-1]] if len(w) else np.inf), int(tr.sum())
    ansF = np.zeros(N, bool); ansFE = np.zeros(N, bool); ansFEE = np.zeros(N, bool); used = np.empty(N, dtype=object); usedE = np.empty(N, dtype=object)
    allm = np.ones(N, bool)
    for f in range(5):
        te = fold == f
        tera = {E: thr(era == E, f)[0] for E in set(era)}
        for F in set(fam):
            fm = fam == F; tf, nf = thr(fm, f); lvlF = "family"
            m = fm & te; ansF[m] = raw[m] >= tf
            for E in set(era):
                cm = fm & (era == E); tc, nc = thr(cm, f)
                if nc >= MIN_CELL: t_, lvl = tc, "family_era"
                else: t_, lvl = tf, lvlF
                mm = cm & te; ansFE[mm] = raw[mm] >= t_; used[mm] = lvl
                t2, l2 = (tc, "family_era") if nc >= MIN_CELL else (tera[E], "era")
                ansFEE[mm] = raw[mm] >= t2; usedE[mm] = l2
    ans = {"F": ansF, "FE": ansFE, "FEE": ansFEE}

    def block(m):
        out = {"cves": int(m.sum()), "pick": round(float(ok[m].mean()), 4)}
        for v, a_ in ans.items():
            a = a_ & m; out[v] = {"answered": round(float(a.sum() / m.sum()), 4), "accuracy": round(float(ok[a].mean()), 4) if a.any() else None}
        return out
    cells = {}
    for F in sorted(set(fam)):
        for E in [e for e, _, _ in ERAS]:
            m = (fam == F) & (era == E)
            if m.sum(): cells[f"{F}|{E}"] = {**block(m), "line_used": dict(collections.Counter(used[m])), "line_used_FEE": dict(collections.Counter(usedE[m]))}
    under = {v: {"below_0.95": sum(1 for c in cells.values() if c[v]["accuracy"] is not None and c[v]["accuracy"] < 0.95 and c["cves"] >= 200),
                 "below_0.945": sum(1 for c in cells.values() if c[v]["accuracy"] is not None and c[v]["accuracy"] < 0.945 and c["cves"] >= 200)}
             for v in ans}
    res = {"script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(), "inputs": [L1, SPEC, GCVES], "min_cell": MIN_CELL,
           "eras": [e for e, _, _ in ERAS], "overall": block(allm), "by_split": {s: block(spl == s) for s in ("train", "val")},
           "by_era": {E: block(era == E) for E in [e for e, _, _ in ERAS]}, "segments_under_line_(cells_with_200+_cves)": under,
           "cells": cells}
    json.dump(res, open(OUT, "w"), indent=1)
    with gzip.open(OUT.replace(".json", "_cves.jsonl.gz"), "wt") as fo:
        for i, c in enumerate(ids):
            fo.write(json.dumps({"id": c, "family": fam[i], "era": era[i], "fold": int(fold[i]), "ok": bool(ok[i]), "raw": float(raw[i]),
                                 "line_used": used[i], "line_used_FEE": usedE[i], "answered": {v: bool(ans[v][i]) for v in ans}}) + "\n")
    for k, b in [("overall", res["overall"])] + [(f"split {s}", v) for s, v in res["by_split"].items()] + [(f"era {e}", v) for e, v in res["by_era"].items()]:
        print(f"{k:16s} n={b['cves']:6d} " + "  ".join(f"{v}: ans {b[v]['answered']:.4f} acc {b[v]['accuracy']}" for v in ans), flush=True)
    print("segments under the line:", under, flush=True)


if __name__ == "__main__":
    main()
