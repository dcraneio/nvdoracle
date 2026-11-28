#!/usr/bin/env python3
"""Graded vs exact picker label, per metric, out of fold (2026-10-25). Read-only. Gold picks: base = proof-r1/chain-r3 pick_vectors,
graded = the arm's pick_vectors. Serve = gold pick overridden by the stored pm-r1 pick where it differs and its confidence >= 0.7. Truth = NVD from
the gold out-of-fold serve file (oof_gold_cves). Split by whether NVD's exact vector is among the CVE's candidates (table candidates.npy).
Usage: OUT_JSON BASE_DIR ARM_DIR PM_OOF OOF_GOLD_CVES"""
import gzip, json, sys
import numpy as np
OUT, B, A, PMF, OOFG = sys.argv[1:6]; M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]; ORD = ["PR", "C", "I", "A", "AV", "AC", "UI", "S"]
VALUES = {"AV": ["N", "A", "L", "P"], "AC": ["L", "H"], "PR": ["N", "L", "H"], "UI": ["N", "R"], "S": ["U", "C"], "C": ["H", "L", "N"], "I": ["H", "L", "N"], "A": ["H", "L", "N"]}
def vd(s): return dict(p.split(":") for p in s.split("/") if ":" in p)
def rd(p): return {r["id"]: r for r in map(json.loads, gzip.open(p, "rt"))}
b, a = rd(B + "/pick_vectors_cves.jsonl.gz"), rd(A + "/pick_vectors_cves.jsonl.gz"); og = rd(OOFG); pm = rd(PMF)
ids = sorted(b); assert set(a) == set(b)
t = np.load(B + "/table/features_one.npz", allow_pickle=True); tid = [str(x) for x in t["train_ids"]]; g = t["gtrain"].astype(np.int64); C = np.load(B + "/table/candidates.npy")
starts = np.r_[0, np.flatnonzero(np.diff(g)) + 1, len(g)][:len(tid) + 1]  # CVE i's candidates: rows starts[i]:starts[i + 1]
GI = np.array([[VALUES[m].index(nv[m]) for m in M] for nv in (vd(og[c]["nvd"]) for c in tid)], dtype=C.dtype).reshape(len(tid), len(M))
hit = (C[:starts[-1]] == np.repeat(GI, np.diff(starts), axis=0)).all(1)  # candidate row equals NVD's vector
has = dict(zip(tid, np.logical_or.reduceat(hit, starts[:-1]).tolist() if len(tid) else []))
def serve(gp, c):
    return {m: (pm[c]["pick"][m] if (pm[c]["pick"][m] != gp[m] and pm[c]["conf"][m] >= 0.7) else gp[m]) for m in M}
res = {"cves": len(ids), "exact_in_candidates": sum(has.values()), "metrics": {}}
pops = {"all": lambda c: True, "exact_in_cands": lambda c: has[c], "no_exact_cand": lambda c: not has[c], "2025": lambda c: str(og[c]["era"]) == "2025"}
PB = {c: vd(b[c]["pick"]) for c in ids}; PA = {c: vd(a[c]["pick"]) for c in ids}; NV = {c: vd(og[c]["nvd"]) for c in ids}  # parsed once
SB = {c: serve(PB[c], c) for c in ids}; SA = {c: serve(PA[c], c) for c in ids}
popids = {pn: [c for c in ids if sel(c)] for pn, sel in pops.items()}
for m in ORD:
    o = {}
    for pn in pops:
        s = popids[pn]; n = len(s); tr = {c: NV[c][m] for c in s}
        gb = sum(PB[c][m] == tr[c] for c in s); ga = sum(PA[c][m] == tr[c] for c in s)
        sbk = {c: SB[c][m] == tr[c] for c in s}; sak = {c: SA[c][m] == tr[c] for c in s}
        gn = sum(sak[c] and not sbk[c] for c in s); ln = sum(sbk[c] and not sak[c] for c in s)
        o[pn] = {"n": n, "gold_acc_base": round(100 * gb / n, 4), "gold_acc_graded": round(100 * ga / n, 4), "gold_net": ga - gb,
                 "serve_acc_base": round(100 * sum(sbk.values()) / n, 4), "serve_acc_graded": round(100 * sum(sak.values()) / n, 4), "serve_gains": gn, "serve_losses": ln, "serve_net": gn - ln, "serve_points": round(100 * (gn - ln) / n, 4)}
    fo = {}
    for f in range(5):
        s = [c for c in ids if b[c]["fold"] == f]; fo[str(f)] = sum((SA[c][m] == NV[c][m]) - (SB[c][m] == NV[c][m]) for c in s)
    o["serve_net_per_fold"] = fo; res["metrics"][m] = o
ex_b = sum(all(PB[c][m] == NV[c][m] for m in M) for c in ids); ex_a = sum(all(PA[c][m] == NV[c][m] for m in M) for c in ids)
res["gold_exact_vector"] = {"base": ex_b, "graded": ex_a}
json.dump(res, open(OUT, "w"), indent=1)
print("CVEs", len(ids), "exact NVD vector among candidates", res["exact_in_candidates"], "| gold exact vector base / graded", ex_b, ex_a)
for m in ORD:
    o = res["metrics"][m]
    print("%-2s " % m + " | ".join("%s n%d serve %.4f->%.4f net %+d (%+.4f) gold net %+d" % (p, o[p]["n"], o[p]["serve_acc_base"], o[p]["serve_acc_graded"], o[p]["serve_net"], o[p]["serve_points"], o[p]["gold_net"]) for p in ("all", "no_exact_cand", "exact_in_cands")) + " | folds %s" % o["serve_net_per_fold"])
