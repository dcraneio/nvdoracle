#!/usr/bin/env python3
"""2026 serve with the graded-label gold models vs today's serve (2026-10-25). Read-only. Per metric: serve and gold accuracy,
paired net, split by whether NVD's exact vector is among the gold candidates. Usage: OUT_JSON BASE_SERVE_DIR ARM_SERVE_DIR"""
import gzip, json, sys
OUT, B, A = sys.argv[1:4]; M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]; ORD = ["PR", "C", "I", "A", "AV", "AC", "UI", "S"]
def vd(s): return dict(p.split(":") for p in s.split("/") if ":" in p)
def rd(p): return {r["id"]: r for r in map(json.loads, gzip.open(p, "rt"))}
ab, aa, gb, ga = rd(B + "/arb_cves.jsonl.gz"), rd(A + "/arb_cves.jsonl.gz"), rd(B + "/gold_cves.jsonl.gz"), rd(A + "/gold_cves.jsonl.gz")
ids = sorted(ab); assert set(aa) == set(ids); has = {c: bool(gb[c].get("gold_in_candidates")) for c in ids}
res = {"cves": len(ids), "exact_in_candidates": sum(has.values()), "metrics": {}}
NV = {c: vd(ab[c]["nvd"]) for c in ids}; PB = {c: vd(ab[c]["pick"]) for c in ids}; PA = {c: vd(aa[c]["pick"]) for c in ids}  # parsed once
GB = {c: vd(gb[c]["pick"]) for c in ids}; GA = {c: vd(ga[c]["pick"]) for c in ids}
for m in ORD:
    o = {}
    for pn, sel in (("all", lambda c: True), ("no_exact_cand", lambda c: not has[c]), ("exact_in_cands", lambda c: has[c])):
        s = [c for c in ids if sel(c)]; n = len(s); t = {c: NV[c][m] for c in s}
        okb = {c: PB[c][m] == t[c] for c in s}; oka = {c: PA[c][m] == t[c] for c in s}
        g_ = sum(oka[c] and not okb[c] for c in s); l_ = sum(okb[c] and not oka[c] for c in s)
        o[pn] = {"n": n, "serve_base": round(100 * sum(okb.values()) / n, 4), "serve_graded": round(100 * sum(oka.values()) / n, 4), "gains": g_, "losses": l_, "net": g_ - l_, "points": round(100 * (g_ - l_) / n, 4),
                 "gold_net": sum(GA[c][m] == t[c] for c in s) - sum(GB[c][m] == t[c] for c in s)}
    res["metrics"][m] = o
res["exact_vector"] = {"base": sum(ab[c]["pick"] == ab[c]["nvd"] for c in ids), "graded": sum(aa[c]["pick"] == aa[c]["nvd"] for c in ids)}
json.dump(res, open(OUT, "w"), indent=1)
print("CVEs", len(ids), "exact in candidates", res["exact_in_candidates"], "| exact vector base / graded", res["exact_vector"])
for m in ORD:
    o = res["metrics"][m]; print("%-2s " % m + " | ".join("%s n%d serve %.4f->%.4f net %+d (%+.4f) [+%d/-%d] gold net %+d" % (p, o[p]["n"], o[p]["serve_base"], o[p]["serve_graded"], o[p]["net"], o[p]["points"], o[p]["gains"], o[p]["losses"], o[p]["gold_net"]) for p in ("all", "no_exact_cand", "exact_in_cands")))
