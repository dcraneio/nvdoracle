#!/usr/bin/env python3
"""Internal consistency of the encoder+ranker on near-identical description pairs (2026-10-15).
Pairs rebuilt exactly as analysis/nvd_conflict_audit.py (TF-IDF word 1-2 grams, min_df 2, sublinear; each CVE's TOPK=5 most similar
others; unordered pairs with cosine >= SIM; population = CVEs in split train+val with an NVD first-v3.1 scoring time), so the model is
measured on the same pairs NVD's self-consistency was measured on (results/conflict-audit-20261010: 28,929 pairs, 4,071 conflicting).
Per pair, three vectors per side: NVD's label, the locked reranker's pick (force_first per-CVE file, field "pick"), and the gold encoder's
own out-of-fold pick (heldout_preds from the fold model that never trained on the CVE). Agreement = identical vector on both sides.
Reported: pair agreement for NVD / locked / encoder-OOF, overall, on identical text (sim == 1.0), split by whether NVD agreed on the pair,
restricted to pairs the locked system answered on both sides, per-metric disagreement counts, and on NVD's conflicting pairs whether the
model sides with the same side consistently (agreement) and with which side (the higher-scoring NVD vector or the lower). Unit = pairs.
Usage: PYTHONPATH=<repo root> python3 analysis/model_pair_consistency.py OUT_DIR LABELS META CNA_ASOF SPLIT FORCE_FIRST_CVES_GZ RUNDIR[,RUNDIR...] [SIM]
Writes OUT_DIR/model_pair_consistency.json and _pairs.jsonl.gz (one row per pair) and run.log. CPU; read-only on inputs."""
import collections, gzip, hashlib, json, os, sys, time
import numpy as np

OUT, LAB, META, CNA, SPLIT, FF, RUNS = sys.argv[1:8]; SIM = float(sys.argv[8]) if len(sys.argv) > 8 else 0.95
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]; TOPK = 5
os.makedirs(OUT, exist_ok=True); t0 = time.time(); LOGF = open(os.path.join(OUT, "run.log"), "a", encoding="utf-8")
def log(*a):
    s = "%5.0fs %s" % (time.time() - t0, " ".join(str(x) for x in a)); print(s, flush=True); LOGF.write(s + "\n"); LOGF.flush()
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 24), b""): h.update(b)
    return h.hexdigest()
def vd(s): return tuple(p.split(":")[1] for p in s.split("/") if ":" in p and p.split(":")[0] in M)
from analysis import cvss31, textsim  # repo root on PYTHONPATH
def score(v): return cvss31.base_score("CVSS:3.1/" + "/".join("%s:%s" % (m, x) for m, x in zip(M, v)))
inputs = {"script_sha256": sha(__file__), "labels": sha(LAB), "meta": sha(META), "cna_asof": sha(CNA), "split": sha(SPLIT), "force_first_cves": sha(FF), "sim": SIM, "topk": TOPK, "runs": []}

sp = json.load(open(SPLIT))["ids"]; keep = set(sp["train"]) | set(sp.get("val", []))
desc, nvd = {}, {}
for l in gzip.open(LAB, "rt"):
    r = json.loads(l)
    if r["id"] in keep: desc[r["id"]] = r["desc"]; nvd[r["id"]] = vd(r["vector"])
has_q = set()
for l in gzip.open(CNA, "rt"):
    r = json.loads(l)
    if r["id"] in desc and r.get("nvd_first_31"): has_q.add(r["id"])
ids = sorted(c for c in desc if c in has_q); N = len(ids)
locked, answered, lok = {}, {}, {}
for l in gzip.open(FF, "rt"):
    r = json.loads(l)
    if r["id"] in desc: locked[r["id"]] = vd(r["pick"]); answered[r["id"]] = bool(r["LOCKED"]["answered"]); lok[r["id"]] = bool(r["LOCKED"]["ok"])
enc = {}
for rd in RUNS.split(","):
    hp = os.path.join(rd, "final", "heldout_bf16", "heldout_preds.jsonl.gz")
    if not os.path.exists(hp): log("SKIP no heldout:", rd); continue
    inputs["runs"].append({"run": rd, "heldout_sha256": sha(hp)})
    for l in gzip.open(hp, "rt"):
        r = json.loads(l)
        if r["id"] in desc: enc[r["id"]] = vd(r["pred"])
log("cves", N, "locked picks", len(locked), "encoder oof picks", len(enc))

from sklearn.feature_extraction.text import TfidfVectorizer
X = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, dtype=np.float32).fit_transform([desc[c] for c in ids]).tocsr()
pairs = set()
# each CVE's TOPK most similar others (self excluded) with cosine >= SIM, as nvd_conflict_audit.py builds them
for i, hits in enumerate(textsim.rows_topk_at_least(X, X, np.arange(N), TOPK, SIM)):
    for j, v in hits:
        a, b = sorted((i, j)); pairs.add((a, b, float(v)))
log("pairs >= sim", len(pairs))

def agree(d, a, b): return None if (a not in d or b not in d) else d[a] == d[b]
def diffm(d, a, b): return [m for i, m in enumerate(M) if d[a][i] != d[b][i]] if (a in d and b in d) else None
rows = []
for a, b, sim in sorted(pairs):
    ca, cb = ids[a], ids[b]
    row = {"a": ca, "b": cb, "sim": round(sim, 4), "identical": sim >= 0.9999,
           "nvd_agree": agree(nvd, ca, cb), "locked_agree": agree(locked, ca, cb), "enc_agree": agree(enc, ca, cb),
           "nvd_diff": diffm(nvd, ca, cb), "locked_diff": diffm(locked, ca, cb), "enc_diff": diffm(enc, ca, cb),
           "both_answered": bool(answered.get(ca)) and bool(answered.get(cb)), "locked_ok": [lok.get(ca), lok.get(cb)]}
    if row["nvd_agree"] is False and ca in locked and cb in locked:
        sa, sb = score(nvd[ca]), score(nvd[cb]); hi = nvd[ca] if sa >= sb else nvd[cb]; lo = nvd[cb] if sa >= sb else nvd[ca]
        sides = []
        for c in (ca, cb):
            p = locked[c]; sides.append("higher" if p == hi and p != lo else "lower" if p == lo and p != hi else "neither")
        row["locked_side_on_nvd_conflict"] = sides
    rows.append(row)

def tab(sel, label):
    r = [x for x in rows if sel(x)]; n = len(r)
    def rate(k):
        v = [x[k] for x in r if x[k] is not None]; return {"pairs": len(v), "agree": round(sum(v) / len(v), 4) if v else None}
    def permetric(k):
        c = collections.Counter()
        for x in r:
            if x[k]: c.update(x[k])
        return dict(c.most_common())
    return {"label": label, "pairs": n, "nvd": rate("nvd_agree"), "locked": rate("locked_agree"), "encoder_oof": rate("enc_agree"),
            "disagreeing_metric_counts": {"nvd": permetric("nvd_diff"), "locked": permetric("locked_diff"), "encoder_oof": permetric("enc_diff")}}
res = {"inputs": inputs, "unit": "pairs", "cves": N,
       "all_pairs": tab(lambda x: True, "all near-identical pairs"),
       "identical_text": tab(lambda x: x["identical"], "sim == 1.0"),
       "nvd_agrees": tab(lambda x: x["nvd_agree"] is True, "pairs where NVD gave the same vector"),
       "nvd_conflicts": tab(lambda x: x["nvd_agree"] is False, "pairs where NVD gave different vectors"),
       "both_answered": tab(lambda x: x["both_answered"], "pairs the locked system answered on both sides"),
       "both_answered_nvd_conflicts": tab(lambda x: x["both_answered"] and x["nvd_agree"] is False, "answered both sides, NVD conflicting")}
conf = [x for x in rows if x["nvd_agree"] is False and x.get("locked_side_on_nvd_conflict")]
side = collections.Counter(); consistent_side = collections.Counter()
for x in conf:
    s = x["locked_side_on_nvd_conflict"]; side.update(s)
    if x["locked_agree"]: consistent_side[s[0]] += 1
res["locked_on_nvd_conflicts"] = {"pairs": len(conf), "model_agrees_with_itself": round(sum(1 for x in conf if x["locked_agree"]) / max(len(conf), 1), 4),
    "per_side_pick_counts_(2_per_pair)": dict(side), "when_model_consistent_which_nvd_side": dict(consistent_side),
    "matches_one_nvd_side_both_cves": sum(1 for x in conf if x["locked_agree"] and x["locked_side_on_nvd_conflict"][0] != "neither")}
# 2x2: NVD agree x model agree
ct = collections.Counter((x["nvd_agree"], x["locked_agree"]) for x in rows if x["locked_agree"] is not None)
res["nvd_x_locked"] = {"%s_%s" % ("nvdAgree" if k[0] else "nvdConflict", "lockedAgree" if k[1] else "lockedConflict"): v for k, v in ct.items()}
res["seconds"] = round(time.time() - t0, 1)
with gzip.open(os.path.join(OUT, "model_pair_consistency_pairs.jsonl.gz.part"), "wt", encoding="utf-8") as fo:
    for x in rows: fo.write(json.dumps(x) + "\n")
os.replace(os.path.join(OUT, "model_pair_consistency_pairs.jsonl.gz.part"), os.path.join(OUT, "model_pair_consistency_pairs.jsonl.gz"))
json.dump(res, open(os.path.join(OUT, "model_pair_consistency.json.part"), "w"), indent=1); os.replace(os.path.join(OUT, "model_pair_consistency.json.part"), os.path.join(OUT, "model_pair_consistency.json"))
log("done", json.dumps({k: res[k] for k in ("all_pairs", "identical_text", "nvd_conflicts", "locked_on_nvd_conflicts", "nvd_x_locked")}))
