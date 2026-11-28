#!/usr/bin/env python3
"""NVD conflict audit: near-identical CVEs with different NVD vectors -- defensible drift, wrong by FIRST, or undecidable?
2026-10-10. CPU; read-only on inputs. Train and val splits only (test CVEs are never read past the id filter).

Pairs: TF-IDF (word 1-2 grams, min_df 2, sublinear, fit on train+val descriptions); for every CVE its 5 most similar other CVEs;
unordered pairs with cosine >= SIM whose NVD vectors differ. Unit = (pair, metric) for each metric where the two NVD values differ.
Each unit gets independent flags and one exclusive class (priority order as listed):
  first_rule   both descriptions trigger the same FIRST rule for this metric (docs/SCORING_GUIDANCE.md, cited below); the side whose
               value matches the rule is 'on spec', the other 'off spec' (or both off spec)
                 S  XSS or open redirect -> C (UG 3.5 ex.4 p11; EX #16, #25);  SQL injection (no XSS) -> U (UG 3.5 ex.7 p12)
                 UI XSS or CSRF -> R (SPEC 2.1.4 p9; EX #16, #20, #25)
                 PR reflected XSS or CSRF, no authentication wording -> N (SPEC 2.1.3 guidance p9; EX #20, #25)
                 AV user opens a crafted/malicious file or document, no browser/web-page wording -> L (UG 3.3 p10, 3.10 p15-16; EX #8, #17, #26)
  era_drift    the two CVEs were scored by NVD in different quarters, and each one's value equals the majority value for that metric
               among OTHER CVEs of its group (assigner + CNA CWE when that group has >= 200 CVEs, else assigner) scored in its own quarter
               (>= MIN_Q such CVEs) -- each side consistent with its era's practice
  undecidable  neither description contains wording that bears on this metric (CUES below)
  stated       wording bearing on the metric is present, and NVD still split
Usage: PYTHONPATH=<repo root> python3 analysis/nvd_conflict_audit.py OUT_JSON LABELS META CNA_ASOF SPLIT [SIM]
"""
import collections, datetime as dt, gzip, hashlib, json, re, sys
import numpy as np
from analysis import textsim  # repo root on PYTHONPATH

OUT, LAB, META, CNA, SPLIT = sys.argv[1:6]
SIM = float(sys.argv[6]) if len(sys.argv) > 6 else 0.95
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]; MIN_Q, GROUP_MIN, TOPK = 10, 200, 5
XSS = re.compile(r"cross[- ]site scripting|\bxss\b", re.I); REFL = re.compile(r"reflected", re.I); STORED = re.compile(r"\bstored\b|persistent", re.I)
CSRF = re.compile(r"cross[- ]site request forgery|\bcsrf\b|\bxsrf\b", re.I); REDIR = re.compile(r"open redirect|url redirection", re.I)
SQLI = re.compile(r"sql injection", re.I); AUTHW = re.compile(r"\bauthenticated\b|logged[- ]in|privileg|administrator|\badmin\b|subscriber|contributor", re.I)
FILEOPEN = re.compile(r"(open(s|ing)?|view(s|ing)?|load(s|ing)?|process(es|ing)?) an? (specially )?(crafted|malicious|malformed) (file|document|image|project|archive)|(crafted|malicious|malformed) (file|document) (that|which) (is|must be) opened", re.I)
WEBW = re.compile(r"browser|web page|webpage|website|url\b|link\b", re.I)
CUES = {
    "AV": r"\blocal(ly)?\b|physical|adjacent|same network|network|remote(ly)?|over the internet|bluetooth|usb",
    "AC": r"race condition|man[- ]in[- ]the[- ]middle|non[- ]default|specific configuration|timing|brute[- ]?force|predict",
    "PR": r"unauthenticated|without authentication|authenticated|logged[- ]in|privileg|administrator|\badmin\b|credentials|any user",
    "UI": r"user interaction|victim|trick(ing)?|convinc|social engineering|click|visit|open(s|ing)? a|crafted (link|url|page)|cross[- ]site",
    "S": r"sandbox|escape|guest|hypervisor|host os|container|cross[- ]site|other (components|systems)|browser",
    "C": r"disclos|leak|expos|read arbitrary|sensitive|obtain|information|confidential|execute arbitrary|code execution",
    "I": r"modif|tamper|overwrite|write arbitrary|inject|alter|spoof|forge|upload|delete|execute arbitrary|code execution",
    "A": r"denial[- ]of[- ]service|\bdos\b|crash|hang|exhaust|infinite loop|out[- ]of[- ]memory|reboot|unavailab|execute arbitrary|code execution",
}
CX = {m: re.compile(p, re.I) for m, p in CUES.items()}


def vd(s):
    return dict(zip(M, (x.split(":")[1] if ":" in x else x for x in s.split("/") if not x.startswith("CVSS"))))


def rule(m, t):
    """FIRST-rule value for metric m given description t, or None."""
    x, c = bool(XSS.search(t)), bool(CSRF.search(t))
    if m == "S":
        if x or REDIR.search(t): return "C"
        if SQLI.search(t): return "U"
    if m == "UI" and (x or c): return "R"
    if m == "PR" and ((x and REFL.search(t) and not STORED.search(t)) or c) and not AUTHW.search(t): return "N"
    if m == "AV" and FILEOPEN.search(t) and not WEBW.search(t): return "L"
    return None


def quarter(s):
    d = dt.datetime.fromisoformat(s[:19]); return f"{d.year}Q{(d.month - 1) // 3 + 1}"


def main():
    from sklearn.feature_extraction.text import TfidfVectorizer
    sp = json.load(open(SPLIT))["ids"]; keep = set(sp["train"]) | set(sp["val"])
    desc, vec = {}, {}
    for l in gzip.open(LAB, "rt"):
        r = json.loads(l)
        if r["id"] in keep: desc[r["id"]] = r["desc"]; vec[r["id"]] = vd(r["vector"])
    meta = {}
    for l in gzip.open(META, "rt"):
        r = json.loads(l)
        if r["id"] in desc: meta[r["id"]] = (r.get("source") or "", (r.get("cwe_cna") or ["none"])[0])
    qtr = {}
    for l in gzip.open(CNA, "rt"):
        r = json.loads(l)
        if r["id"] in desc and r.get("nvd_first_31"): qtr[r["id"]] = quarter(r["nvd_first_31"])
    ids = sorted(c for c in desc if c in qtr); N = len(ids)
    gsize = collections.Counter("|".join(meta.get(c, ("", "none"))) for c in ids)
    group = {c: ("|".join(meta.get(c, ("", "none"))) if gsize["|".join(meta.get(c, ("", "none")))] >= GROUP_MIN else meta.get(c, ("", ""))[0]) for c in ids}
    gq = collections.defaultdict(collections.Counter)
    for c in ids:
        for m in M: gq[(group[c], qtr[c], m)][vec[c][m]] += 1
    X = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, dtype=np.float32).fit_transform([desc[c] for c in ids]).tocsr()
    print("cves", N, "tfidf", X.shape, flush=True)
    pairs = set()
    # each CVE's TOPK most similar others (self excluded) with cosine >= SIM, in np.argpartition order, as the dense block search
    for i, hits in enumerate(textsim.rows_topk_at_least(X, X, np.arange(N), TOPK, SIM)):
        for j, v in hits:
            a, b = sorted((i, j)); pairs.add((a, b, float(v)))
    print("pairs >= sim", len(pairs), flush=True)
    units = []; npairs = collections.Counter()
    for a, b, sim in pairs:
        ca, cb = ids[a], ids[b]; npairs["pairs"] += 1
        diff = [m for m in M if vec[ca][m] != vec[cb][m]]
        if not diff: continue
        npairs["conflicting_pairs"] += 1
        for m in diff:
            va, vb = vec[ca][m], vec[cb][m]; ra, rb = rule(m, desc[ca]), rule(m, desc[cb])
            fr = ra is not None and ra == rb
            def era_ok(c, v):
                cnt = gq[(group[c], qtr[c], m)].copy(); cnt[v] -= 1
                n = sum(cnt.values())
                return n >= MIN_Q and cnt.most_common(1)[0][0] == v
            drift = qtr[ca] != qtr[cb] and era_ok(ca, va) and era_ok(cb, vb)
            cue = bool(CX[m].search(desc[ca]) or CX[m].search(desc[cb]))
            cls = "first_rule" if fr else ("era_drift" if drift else ("undecidable" if not cue else "stated"))
            side = None
            if fr: side = "one_on_spec" if (va == ra) != (vb == ra) else ("both_off_spec" if va != ra and vb != ra else "both_on")
            units.append({"a": ca, "b": cb, "sim": round(sim, 3), "metric": m, "va": va, "vb": vb, "qa": qtr[ca], "qb": qtr[cb],
                          "class": cls, "first_rule": fr, "rule_value": ra if fr else None, "spec_side": side, "era_drift": drift, "cue": cue})
    byc = collections.Counter(u["class"] for u in units); bym = collections.defaultdict(collections.Counter)
    for u in units: bym[u["metric"]][u["class"]] += 1
    spec = collections.Counter((u["metric"], u["rule_value"], u["spec_side"]) for u in units if u["first_rule"])
    flags = collections.Counter((u["first_rule"], u["era_drift"], u["cue"]) for u in units)
    off = collections.Counter()
    for u in units:
        if u["first_rule"] and u["spec_side"] == "one_on_spec":
            off_q = u["qa"] if u["va"] != u["rule_value"] else u["qb"]; off[off_q[:4]] += 1
    n = len(units)
    res = {"script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(), "inputs": [LAB, META, CNA, SPLIT], "sim": SIM, "cves": N,
           "pairs": dict(npairs), "units": n, "by_class": {k: {"n": v, "share": round(v / n, 4)} for k, v in byc.most_common()},
           "by_metric": {m: dict(bym[m]) for m in M if bym[m]},
           "first_rule_detail": [{"metric": k[0], "rule_value": k[1], "spec_side": k[2], "n": v} for k, v in spec.most_common()],
           "off_spec_side_by_scoring_year": dict(sorted(off.items())),
           "independent_flags_(first_rule,era_drift,cue)": {str(k): v for k, v in flags.most_common()}}
    json.dump(res, open(OUT, "w"), indent=1)
    with gzip.open(OUT.replace(".json", "_units.jsonl.gz"), "wt") as fo:
        for u in units: fo.write(json.dumps(u) + "\n")
    print(json.dumps({k: res[k] for k in ("cves", "pairs", "units", "by_class", "by_metric", "first_rule_detail", "off_spec_side_by_scoring_year")}, indent=1))


if __name__ == "__main__":
    main()
