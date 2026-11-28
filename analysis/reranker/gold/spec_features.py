"""Family-specific (specialized-expert) columns for the gold reranker table (2026-10-10; speed work 2026-10-24).

For three source families a family-specific key is derived per CVE; each candidate then gets, per metric, the share of the family's
CVEs with the same key whose NVD value equals the candidate's, plus the exact-vector share -- computed only from CVEs in OTHER folds
(common.cve_folds), NaN when fewer than MIN_N such CVEs.
  kernel     spec1 = stated bug class (kernel_classes.py per-CVE file; 'none' if none)
  vuldb      spec1 = vulnerability type from VulDB's template ('leads to / results in <type>'), the TOP_TYPES most frequent kept,
             others 'other', no match 'none'
  wordpress  spec1 = stated privilege level (the sentence-style reader of pr_wp_privilege.py 46ee1414, on the description and the CVE's
             Wordfence feed sections; references win over the description when both read; 'conflict' / 'none'),
             spec2 = vulnerability type from the Wordfence feed title (text after ' - ' on its first line, privilege tags and 'via ...'
             removed, lower-cased; TOP_TYPES kept, others 'other', no title 'none')
All other families get NaN in these columns. Candidates come from the table's candidates.npy; every row's label must equal candidate
== NVD vector. Columns (inserted before the categorical pair): spec{1,2}_logn, spec{1,2}_share_<m>, spec{1,2}_exact.
Writes OUT_NPZ (uncompressed) and OUT_NPZ with .json.
Usage: python analysis/reranker/gold/spec_features.py OUT_NPZ BASE_NPZ LABELS LEVEL1_CVES KERNEL_CLASSES_CVES SECTIONS_FACTS CANDIDATES_NPY"""
import collections, hashlib, json, math, os, re, sys

import numpy as np

from analysis.reranker.gold import secfacts
from analysis.reranker.gold.common import M, NS, SLOT, VALUES, by_id, cve_folds, jsonl, read_labels

MIN_N, TOP_TYPES = 10, 40
VTYPE = re.compile(r"(?:leads? to|results? in|resulting in|can lead to|lead to)\s+(?:an?\s+|the\s+)?([a-z][a-z0-9 \-/']{2,60}?)"
                   r"(?=\.|,|\s+vulnerabilit|\s+of\s|\s+in\s|\s+via\s|\s+through\s|$)", re.I)
ROLES = r"(subscriber|contributor|author|editor|administrator|admin|super[- ]?admin|customer|shop[- ]manager|instructor|student|vendor|member)"
RX_N = re.compile(r"\bunauthenticated\b|without (any )?authentication|no authentication", re.I)
RX_ROLE = [re.compile(p, re.I) for p in (ROLES + r"[- ]level (access|privileges?|permissions?|users?)", r"role as low as (an? )?" + ROLES,
                                          r"at least (an? )?" + ROLES + r"[- ]?(level|privileges?|role|access|permissions?)",
                                          r"users? with (the |an? )?" + ROLES + r" role")]
RX_WF_TITLE = re.compile(r"\(" + ROLES + r"\+\)", re.I)
RX_AUTH = re.compile(r"\bauthenticated (remote )?(attackers?|users?)", re.I)
HIGH = {"administrator", "admin", "super admin", "superadmin", "super-admin"}
NEW_NAMES = [f"{s}_{x}" for s in ("spec1", "spec2") for x in ["logn"] + ["share_" + m for m in M] + ["exact"]]


def read_priv(t, wf_title=False):
    cls = set()
    if RX_N.search(t):
        cls.add("N")
    roles = []
    for rx in RX_ROLE:
        for m in rx.finditer(t):
            roles += [g.lower() for g in m.groups() if g and re.fullmatch(ROLES, g, re.I)]
    if wf_title:
        roles += [m.group(1).lower() for m in RX_WF_TITLE.finditer(t)]
    for r in roles:
        cls.add("H" if re.sub(r"[- ]", " ", r) in HIGH else "L")
    if not roles and RX_AUTH.search(t) and not re.search(r"\bunauthenticated (remote )?(attackers?|users?)", t, re.I):
        cls.add("L")
    if not cls:
        return None
    if "N" in cls and len(cls) > 1:
        return "conflict"
    if cls == {"L", "H"}:
        return "L"
    return cls.pop()


def wf_type(text):
    first = text.split("\n", 1)[0]
    if " - " not in first:
        return None
    t = first.split(" - ", 1)[1].lower()
    t = re.sub(r"\((un)?authenticated[^)]*\)|\b(un)?authenticated\b|\([a-z \-]+\+\)", " ", t)
    t = re.sub(r"\s+via\s.*$|\s+in\s.*$|\s+through\s.*$", "", t)
    return re.sub(r"\s+", " ", t).strip(" -:") or None


def keys_for(ids, fam, desc, kcls, wf_text):
    """(spec1, spec2) key per CVE (None outside the three families)"""
    N = len(ids); k1, k2 = [None] * N, [None] * N
    vt_raw = {}
    for i, c in enumerate(ids):
        if fam[i] == "vuldb":
            m = VTYPE.search(desc[c]); vt_raw[i] = m.group(1).lower().strip() if m else "none"
    top_vt = {t for t, _ in collections.Counter(v for v in vt_raw.values() if v != "none").most_common(TOP_TYPES)}
    wt_raw = {}
    for i, c in enumerate(ids):
        f_ = fam[i]
        if f_ == "kernel":
            k1[i] = kcls.get(c, "none")
        elif f_ == "vuldb":
            v = vt_raw[i]; k1[i] = v if v in top_vt or v == "none" else "other"
        elif f_ == "wordpress":
            rd = read_priv(desc[c]); rr = None
            for t in wf_text.get(c, []):
                x = read_priv(t, wf_title=True)
                if x:
                    rr = x if rr in (None, x) else "conflict"
            k1[i] = rr or rd or "none"
            wt_raw[i] = next((wf_type(t) for t in wf_text.get(c, []) if wf_type(t)), None) or "none"
    top_wt = {t for t, _ in collections.Counter(v for v in wt_raw.values() if v != "none").most_common(TOP_TYPES)}
    for i, v in wt_raw.items():
        k2[i] = v if v in top_wt or v == "none" else "other"
    return k1, k2


def fold_tables(ids, keys, fam, cve_fold, gold):
    """per (family, key): per-fold slot counts, exact-vector Counters and CVE counts"""
    cnt = collections.defaultdict(lambda: np.zeros((5, NS), np.float32)); ex = collections.defaultdict(lambda: [collections.Counter() for _ in range(5)])
    nn = collections.defaultdict(lambda: np.zeros(5))
    for i, c in enumerate(ids):
        k = keys[i]
        if k is None:
            continue
        kk = (fam[i], k); f_ = cve_fold[i]; nn[kk][f_] += 1; ex[kk][f_][gold[c]] += 1
        for m, v in zip(M, gold[c]):
            cnt[kk][f_, SLOT[(m, v)]] += 1
    return cnt, ex, nn


def main(argv):
    OUT, BASE, LAB, L1, KC, SEC, CANDF = argv
    d = np.load(BASE, allow_pickle=True); names = list(d["names"])
    if names[-2:] != ["cat_src", "cat_cwe"]:
        raise SystemExit(f"{BASE}: the last two columns are not the categorical pair")
    ids = [str(x) for x in d["train_ids"]] + [str(x) for x in d["val_ids"]]; N = len(ids); ntr = len(d["train_ids"])
    y = np.concatenate([d["ytrain"], d["yval"]]).astype(int); grp = np.concatenate([d["gtrain"].astype(np.int64), d["gval"].astype(np.int64) + ntr])
    starts = np.r_[0, np.flatnonzero(np.diff(grp)) + 1, len(grp)]
    CAND = np.load(CANDF)
    if not np.all(grp[starts[:-1]] == np.arange(N)) or CAND.shape != (len(y), 8):
        raise SystemExit("table rows and candidates do not line up")
    cve_fold = cve_folds(N); l1 = by_id(L1)
    fam = [l1[c]["family"] for c in ids]
    if not all(l1[c]["fold"] == cve_fold[i] for i, c in enumerate(ids)):
        raise SystemExit(f"{L1}: folds differ from the reranker's CVE folds")
    lab, _, _ = read_labels(LAB, set(ids)); gold = {c: v for c, (_, v) in lab.items()}; desc = {c: t for c, (t, _) in lab.items()}
    kcls = {r["id"]: r["class"] for r in jsonl(KC)}
    wf_text = secfacts.stage_texts(SEC, "wordfence", {c for c, f_ in zip(ids, fam) if f_ == "wordpress"})
    k1, k2 = keys_for(ids, fam, desc, kcls, wf_text)
    Z = np.full((len(y), len(NEW_NAMES)), np.nan, np.float32)
    bad = 0; tabs = [fold_tables(ids, k1, fam, cve_fold, gold), fold_tables(ids, k2, fam, cve_fold, gold)]
    ex_tot = [{kk: sum(v, collections.Counter()) for kk, v in t[1].items()} for t in tabs]  # exact-vector totals per key
    for i, c in enumerate(ids):
        if k1[i] is None and k2[i] is None:
            continue
        a, b = starts[i], starts[i + 1]; cs = [tuple(VALUES[m][CAND[r_, mi]] for mi, m in enumerate(M)) for r_ in range(a, b)]
        if any(int(v == gold[c]) != y[a + k] for k, v in enumerate(cs)):
            bad += 1; continue
        f_ = cve_fold[i]
        for si, (keys, (cnt, ex, nn)) in enumerate(zip((k1, k2), tabs)):
            if keys[i] is None:
                continue
            kk = (fam[i], keys[i]); n = nn[kk].sum() - nn[kk][f_]
            if n < MIN_N:
                Z[a:b, si * 10] = math.log1p(n); continue
            cc = cnt[kk].sum(0) - cnt[kk][f_]; tot = ex_tot[si].get(kk); fx = ex[kk][f_]
            for k, v in enumerate(cs):
                Z[a + k, si * 10] = math.log1p(n)
                Z[a + k, si * 10 + 1: si * 10 + 9] = [cc[SLOT[(m, x)]] / n for m, x in zip(M, v)]
                Z[a + k, si * 10 + 9] = (tot[v] - fx[v]) / n
    print("candidate rebuild mismatching cves:", bad, flush=True)
    if bad:
        raise SystemExit("rebuild does not match the base table")
    Xall = np.vstack([d["Xtrain"], d["Xval"]]); Xn = np.hstack([Xall[:, :-2], Z, Xall[:, -2:]]); nn_ = names[:-2] + NEW_NAMES + names[-2:]; nt = len(d["ytrain"])
    np.savez(OUT, Xtrain=Xn[:nt], ytrain=d["ytrain"], gtrain=d["gtrain"], Xval=Xn[nt:], yval=d["yval"], gval=d["gval"],
             names=np.array(nn_), train_ids=d["train_ids"], val_ids=d["val_ids"], val_fold=d["val_fold"])
    keyinfo = {F: {"spec1": dict(collections.Counter(k1[i] for i in range(N) if fam[i] == F).most_common(15)),
                   "spec2": dict(collections.Counter(k2[i] for i in range(N) if fam[i] == F).most_common(15))} for F in ("kernel", "vuldb", "wordpress")}
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    info = {"script_sha256": own, "base": BASE, "out": OUT, "columns": len(nn_), "new_columns": NEW_NAMES,
            "params": {"min_n": MIN_N, "top_types": TOP_TYPES}, "rebuild_mismatch_cves": bad, "keys_top15": keyinfo}
    with open(OUT.replace(".npz", ".json"), "w") as f:
        json.dump(info, f, indent=1)
    print(json.dumps(keyinfo, indent=1)[:3000], flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
