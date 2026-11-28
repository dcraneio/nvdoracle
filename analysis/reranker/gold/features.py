"""The gold reranker's 134 base columns, shared by the table builder (table.py, training rows) and the scorer (serve.py, new CVEs),
so both build every candidate row with the same code (the
columns are rerank_feat2.py's minus the emb_/embA_/embC_/asg_ groups).

Candidates: per metric the values with encoder probability >= PMIN plus the argmax; every combination ranked by joint log probability;
the top KMAX kept. Per candidate row: CVE-level columns, candidate log probability / gap / rank / differences from the top vector,
per-metric probabilities and differences, agreement with the CNA vector, the vote of the NN nearest training descriptions (TF-IDF
cosine) and of the nearest same-product neighbour, and the product / assigner / assigner+CWE family statistics, all-time and in the
recent-practice year (rec_), with the recent-minus-all drift."""
import collections, itertools, math

import numpy as np

from analysis.reranker.gold.common import KMAX, M, MIN_N, NN, PMIN, VALUES

FAMS = ("product", "assigner", "assigner_cwe")
NAMES = (["cve_top_logp", "cve_open_metrics", "cve_has_cna", "cve_nn_sim0", "cve_pnn_sim", "cve_desc_len", "cve_nsec",
          "cand_logp", "cand_logp_gap", "cand_rank", "cand_ndiff"] + ["p_" + m for m in M] + ["diff_" + m for m in M]
         + ["cna_nagree", "cna_exact"] + ["cna_agree_" + m for m in M]
         + ["nn_exact_share", "nn0_equal", "pnn_equal"] + ["nn_vote_" + m for m in M]
         + [f + x for f in FAMS for x in ["_exact_share", "_logn"] + ["_freq_" + m for m in M]]
         + ["rec_" + f + x for f in FAMS for x in ["_exact_share", "_logn"] + ["_freq_" + m for m in M] + ["_drift_" + m for m in M]]
         + ["cat_src", "cat_cwe"])
TFIDF = dict(ngram_range=(1, 2), sublinear_tf=True, min_df=2, max_features=400000, dtype=np.float32)


def vectorizer():
    from sklearn.feature_extraction.text import TfidfVectorizer
    return TfidfVectorizer(**TFIDF)


def candidates(probs):
    """([(joint log p, vector, per-metric probabilities)] best first, top KMAX; number of metrics with more than one value)"""
    opts = []
    for m in M:
        p = probs[m]; am = int(np.argmax(p)); opts.append([(VALUES[m][j], float(p[j])) for j in range(len(p)) if p[j] >= PMIN or j == am])
    allc = sorted(((sum(math.log(max(x[1], 1e-12)) for x in cb), tuple(x[0] for x in cb), tuple(x[1] for x in cb)) for cb in itertools.product(*opts)),
                  key=lambda t: -t[0])
    return allc[:KMAX], sum(len(o) > 1 for o in opts)


def fam_keys(c, meta, prod):
    src, cwe = meta.get(c, ("", "none"))
    return {"product": prod.get(c), "assigner": src or None, "assigner_cwe": (src + "|" + cwe) if src else None}


def fam_stats(pool, gold, meta, prod, era, rec_year):
    """per scope ('all': n >= MIN_N; 'rec': CVEs of rec_year, n >= 5) and family kind: key -> (n, vector Counter, per-metric Counters)"""
    out = {}
    for name, sel, mn in (("all", lambda c: True, MIN_N), ("rec", lambda c: era.get(c) == rec_year, 5)):
        st_all = {}
        for kind in FAMS:
            vc = collections.defaultdict(collections.Counter)
            for c in pool:
                if not sel(c):
                    continue
                k = fam_keys(c, meta, prod)[kind]
                if k:
                    vc[k][gold[c]] += 1
            st = {}
            for k, cc in vc.items():
                n = sum(cc.values())
                if n < mn:
                    continue
                pm = [collections.Counter() for _ in M]
                for v_, cnt in cc.items():
                    for mi, x in enumerate(v_):
                        pm[mi][x] += cnt
                st[k] = (n, cc, pm)
            st_all[kind] = st
        out[name] = st_all
    return out


def product_index(pool_ids, prod):
    """{product: [pool positions]}"""
    pprod = collections.defaultdict(list)
    for j, c in enumerate(pool_ids):
        if c in prod:
            pprod[prod[c]].append(j)
    return pprod


def nb_key(pool_path, vec, ids):
    """fingerprint of a neighbour search's inputs (pool matrix file, TF-IDF idf and settings, query ids): the per-metric stage reuses
    the gold stage's search only when its own fingerprint is the same"""
    import hashlib
    from analysis.reranker.gold.common import sha256_file
    h = hashlib.sha256(); h.update(sha256_file(pool_path).encode()); h.update(np.ascontiguousarray(vec.idf_).tobytes())
    h.update(repr(sorted((k, repr(v)) for k, v in vec.get_params().items())).encode()); h.update("\n".join(ids).encode())
    return h.hexdigest()


def neighbour_block(queries, S, prod, pprod, pool_gold, pool_ix=None, with_pos=False):
    """one block of the neighbour search. S: similarity rows of the queries against the pool (dense). Per query: the NN nearest pool
    rows (pool_ix maps pool positions to global pool indices), their similarities, and the nearest same-product row's gold vector and
    similarity (None, 0.0 if none)."""
    res = {}
    for k in range(S.shape[0]):
        c = queries[k]; row = S[k]; top = np.argpartition(-row, NN)[:NN]; top = top[np.argsort(-row[top])]
        pi = pprod.get(prod.get(c), []); pn, ps, jj = None, 0.0, None
        if pi:
            jj = max(pi, key=lambda j: row[j]); pn, ps = pool_gold[jj], float(row[jj])
        res[c] = (top if pool_ix is None else pool_ix[top], row[top].astype(np.float32), pn, ps) + ((jj,) if with_pos else ())
    return res


def candidate_rows(c, probs, nb, fs, x):
    """(rows, labels, candidate vectors) for CVE c. nb: its neighbour tuple; fs: the family statistics it may see; x: dict with gold
    (vector or None), pool_gold, cna, desc_len, nsec, meta, prod, top_src, top_cwe. Labels are -1 when the gold vector is unknown."""
    kept, n_open = candidates(probs); top_lp, top_v = kept[0][0], kept[0][1]
    nn_ix, nn_s, pnn, pnn_sim = nb; cv = x["cna"].get(c); w = nn_s.astype(np.float64); ws = w.sum() or 1.0
    nvecs = [x["pool_gold"][j] for j in nn_ix]; vote = [collections.defaultdict(float) for _ in M]; exact_vote = collections.defaultdict(float)
    for wk, nv in zip(w, nvecs):
        exact_vote[nv] += wk / ws
        for mi, v_ in enumerate(nv):
            vote[mi][v_] += wk / ws
    meta = x["meta"]; k3 = fam_keys(c, meta, x["prod"]); nan = float("nan")
    fams = [fs["all"][f].get(k3[f]) for f in FAMS]; frec = [fs["rec"][f].get(k3[f]) for f in FAMS]
    base = [top_lp, n_open, int(cv is not None), float(nn_s[0]), float(pnn_sim), x["desc_len"](c), x["nsec"].get(c, 0)]
    cat = [x["top_src"].get(meta.get(c, ("", ""))[0], 60), x["top_cwe"].get(meta.get(c, ("", "none"))[1], 60)]
    gold_c = x["gold"](c)
    X, y = [], []
    for r, (lp, v, pv) in enumerate(kept):
        row = base + [lp, lp - top_lp, r, sum(a != b for a, b in zip(v, top_v))] + list(pv) + [int(a != b) for a, b in zip(v, top_v)]
        row += ([sum(a == b for a, b in zip(v, cv)), int(v == cv)] + [int(a == b) for a, b in zip(v, cv)]) if cv else [-1, -1] + [-1] * 8
        row += [exact_vote.get(v, 0.0), int(nvecs[0] == v), int(pnn == v) if pnn else -1] + [vote[mi].get(v_, 0.0) for mi, v_ in enumerate(v)]
        for st in fams:
            if st:
                n, cc, pm = st; row += [cc.get(v, 0) / n, math.log(n)] + [pm[mi].get(v_, 0) / n for mi, v_ in enumerate(v)]
            else:
                row += [-1, -1] + [-1] * 8
        for st, sa in zip(frec, fams):
            if st:
                n, cc, pm = st; fr = [pm[mi].get(v_, 0) / n for mi, v_ in enumerate(v)]
                al = [sa[2][mi].get(v_, 0) / sa[0] for mi, v_ in enumerate(v)] if sa else [nan] * 8
                row += [cc.get(v, 0) / n, math.log(n)] + fr + [a - b if sa else nan for a, b in zip(fr, al)]
            else:
                row += [nan, nan] + [nan] * 16
        X.append(row + cat); y.append(int(v == gold_c) if gold_c else -1)
    return X, y, [v for _, v, _ in kept]
