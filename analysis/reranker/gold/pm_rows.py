"""Per-metric reranker rows: the gold reranker's adjudication done per metric, with the vector composed last (2026-10-18
as pm_rerank_r1.py fef0565d, the measured run; speed work 2026-10-24; the row builder of pm_serve.py).

Rows: one per (CVE, metric, candidate value); candidates are the metric's values with head probability >= PMIN or the argmax. Columns
per row, all scoped to that metric and value:
  head        p(value), log p, rank in the metric, gap to the metric's top, is-top, the metric's entropy; context: every metric's top
              probability and top value code
  CNA         CNA vector present, CNA value for this metric == value
  neighbours  weighted vote share for (metric, value) among the NN nearest training descriptions (features.TFIDF), nearest
              neighbour's value == value, nearest same-product neighbour's value == value
  family      product / assigner / assigner+CWE: share of value on this metric and log n, all-time and in REC_YEAR, and the drift
              (REC_YEAR share - all-time share)
  windows     assigner / assigner+CWE: share of value on this metric in the WIN days ending LAG days before the CVE's scoring time,
              log n; CNA acceptance rate on this metric over ACC_WIN days for the assigner, and rate-if-value-equals-CNA-else-(1-rate)
  kernel      kernel bug-class share of value on this metric, log n
  cve         description length, number of sections, nearest-neighbour similarity, publication year; categorical: assigner (top 60),
              CWE (top 60), family (top 30)
Models (pm_serve.py): per metric a LightGBM lambdarank picker and a binary yes/no whose probability for the picked value is the metric's
confidence. Neighbour pools and family / kernel tables of a training row exclude its own fold; scoring uses the whole pool and tables.
Parallel: the neighbour search runs query blocks on forked workers (cpu_layout.nb_procs, blocks sized by cpu_layout.nb_block; a
block whose queries share a fold masks that fold once); rows_for_par builds rows over contiguous chunks on forked workers (one per physical core), joined in order."""
import collections, math, multiprocessing as mp

import numpy as np

from analysis.reranker.gold import cpu_layout
from analysis.reranker.gold.common import ACC_WIN, DMIN_N, FAMILY, LAG, M, MIN_N, NN, PMIN, VALUES, WIN, fork_pool

SPEC_MIN_N = 10
FAMS = ("product", "assigner", "assigner_cwe"); DFAMS = ("assigner", "assigner_cwe")
COLS = (["p", "logp", "rank", "gap_top", "is_top", "entropy"] + ["ctx_pmax_" + m for m in M] + ["ctx_top_" + m for m in M]
        + ["cna_has", "cna_eq"] + ["nn_vote", "nn0_eq", "pnn_eq"]
        + [f + x for f in FAMS for x in ("_share", "_logn")] + ["rec_" + f + x for f in FAMS for x in ("_share", "_logn", "_drift")]
        + [f"win_{f}{x}" for f in DFAMS for x in ("_share", "_logn")] + ["acc_logn", "acc_rate", "acc_adj"]
        + ["kern_share", "kern_logn"] + ["desc_len", "nsec", "nn_sim0", "pnn_sim", "pub_year"] + ["cat_src", "cat_cwe", "cat_fam"])
CAT = [COLS.index(c) for c in ("cat_src", "cat_cwe", "cat_fam")]
_W = {}  # state the forked workers read


def save_rows(path, ids, g, mi, val, pb, pr):
    """every (CVE, metric, candidate value) row with both model scores: ids, g = CVE index into ids, mi = metric index in M, val = value,
    pb = the binary model's probability that the value is NVD's, pr = the picker's score. Written by pm_serve.py score and pm_rerank.py
    (out of fold and 2026); confidence.py fit and apply read pb for the served value."""
    np.savez_compressed(path, ids=np.array(ids), g=g, mi=mi, val=val, pb=pb, pr=pr)


def family_of(c, meta):
    s = meta.get(c, ("", ""))[0]
    return FAMILY.get(s) or ("a:" + s)


def assigner_keys(meta):
    return {"assigner": lambda c: meta.get(c, ("", ""))[0], "assigner_cwe": lambda c: "|".join(meta.get(c, ("", "none")))}


def fam_key(c, meta, prod, kind):
    src, cwe = meta.get(c, ("", "none"))
    return {"product": prod.get(c), "assigner": src or None, "assigner_cwe": (src + "|" + cwe) if src else None}[kind]


def fam_tables(pool, gold, meta, prod, era, rec_year):
    """per scope ('all': n >= MIN_N; 'rec': REC_YEAR CVEs, n >= 5) and kind: key -> (n, per-metric Counters of values)"""
    out = {}
    for name, sel, mn in (("all", lambda c: True, MIN_N), ("rec", lambda c: era.get(c) == rec_year, 5)):
        st = {}
        for kind in FAMS:
            acc = collections.defaultdict(lambda: [0, [collections.Counter() for _ in M]])
            for c in pool:
                if not sel(c):
                    continue
                k = fam_key(c, meta, prod, kind)
                if k:
                    a = acc[k]; a[0] += 1
                    for mi, x in enumerate(gold[c]):
                        a[1][mi][x] += 1
            st[kind] = {k: (n, pm) for k, (n, pm) in acc.items() if n >= mn}
        out[name] = st
    return out


def kernel_tables(pool, gold, fam_of, kcls):
    nn, cnt = collections.Counter(), collections.defaultdict(lambda: [collections.Counter() for _ in M])
    for c in pool:
        if fam_of.get(c) != "kernel":
            continue
        k = kcls.get(c, "none"); nn[k] += 1
        for mi, x in enumerate(gold[c]):
            cnt[k][mi][x] += 1
    return nn, dict(cnt)


def product_index(pool_ids, prod):
    """{product: array of pool positions}"""
    pprod = collections.defaultdict(list)
    for j, c in enumerate(pool_ids):
        if c in prod:
            pprod[prod[c]].append(j)
    return {k: np.array(v) for k, v in pprod.items()}


def _nb_block(s):
    """one 800-query block (a block whose queries share a fold masks that fold once for the whole block)"""
    W = _W; q_ids, q_fold, pf, pool_prod, prod = W["q_ids"], W["q_fold"], W["pf"], W["pool_prod"], W["prod"]; out = {}
    bs = W["bs"]; S = (W["Xq"][s:s + bs] @ W["XpT"]).toarray()
    qf = None if q_fold is None else q_fold[s:s + bs]
    uniform = qf is not None and all(x == qf[0] for x in qf)
    if uniform:
        S[:, pf == qf[0]] = -1.0
    for k in range(S.shape[0]):
        c = q_ids[s + k]; row = S[k]
        if q_fold is not None and not uniform:
            row[pf == q_fold[s + k]] = -1.0
        top = np.argpartition(-row, NN)[:NN]; top = top[np.argsort(-row[top])]
        pj, ps = None, 0.0
        pi = pool_prod.get(prod.get(c))
        if pi is not None:
            cand = pi if q_fold is None else pi[pf[pi] != q_fold[s + k]]
            if len(cand):
                j = cand[int(np.argmax(row[cand]))]; pj, ps = int(j), float(row[j])
        out[c] = (top, row[top].astype(np.float32), pj, ps)
    return out


def neighbours(q_ids, q_fold, pool_fold, vec, Xp, desc, prod, pool_prod):
    """per query: the NN nearest pool rows whose fold differs from the query's (q_fold None: the whole pool), their similarities, and the
    nearest same-product row (pool position, similarity)"""
    _W.update(q_ids=q_ids, q_fold=q_fold, pf=np.asarray(pool_fold), pool_prod=pool_prod, prod=prod,
              Xq=vec.transform([desc[c] for c in q_ids]), XpT=Xp.T.tocsr())
    P0 = cpu_layout.nb_procs(); _W["bs"] = bs = cpu_layout.nb_block(len(q_ids), P0)
    blocks = list(range(0, len(q_ids), bs)); P = min(len(blocks), P0); out = {}
    if P > 1 and not mp.current_process().daemon:
        pool = fork_pool(P)
        try:
            for d in pool.imap_unordered(_nb_block, blocks):
                out.update(d)
            pool.close(); pool.join()
        finally:
            pool.terminate()
    else:
        for s in blocks:
            out.update(_nb_block(s))
    _W.clear()
    return out


def drift_history(hist_ids, gold, meta, cna, tsc):
    keyf = assigner_keys(meta); H = {"win": {f: {} for f in DFAMS}, "acc": {}}
    for f in DFAMS:
        by = collections.defaultdict(list)
        for c in hist_ids:
            by[keyf[f](c)].append(c)
        for k, cs in by.items():
            cs.sort(key=lambda c: tsc[c]); t = np.array([tsc[c] for c in cs])
            cum = {m: {x: np.r_[0, np.cumsum([gold[c][mi] == x for c in cs])] for x in VALUES[m]} for mi, m in enumerate(M)}
            H["win"][f][k] = (t, cum)
    by = collections.defaultdict(list)
    for c in hist_ids:
        if c in cna:
            by[keyf["assigner"](c)].append(c)
    for k, cs in by.items():
        cs.sort(key=lambda c: tsc[c]); t = np.array([tsc[c] for c in cs])
        H["acc"][k] = (t, {m: np.r_[0, np.cumsum([cna[c][mi] == gold[c][mi] for c in cs])] for mi, m in enumerate(M)})
    return H, keyf


def window(t, t_end, W):
    return int(np.searchsorted(t, t_end - W * 24, side="left")), int(np.searchsorted(t, t_end, side="left"))


def rows_for(ids, probs, ctx, recent):
    """ctx: gold, cna, nb, pool_gold, fs(c), kt(c), fam_of, tsc, t_max, H, keyf, kcls, desc, nsec, pub, meta, prod, top_src, top_cwe,
    top_fam. Returns X, y (-1 without a gold vector), CVE index, metric index, value per row."""
    X, y, gi, mi_, val = [], [], [], [], []
    nan = float("nan")
    for i, c in enumerate(ids):
        pr = probs[c]; gold_c = ctx["gold"].get(c); cv = ctx["cna"].get(c)
        top = {m: int(np.argmax(pr[m])) for m in M}
        cctx = [float(max(pr[m])) for m in M] + [float(top[m]) for m in M]
        nix, nsim, pj, psim = ctx["nb"][c]; w = nsim.astype(np.float64); ws = w.sum() or 1.0
        pool_gold = ctx["pool_gold"]
        FS = ctx["fs"](c); KT = ctx["kt"](c); fam = ctx["fam_of"].get(c, "residual")
        t = ctx["tsc"].get(c); t_end = (t if t is not None else ctx["t_max"] + LAG * 24) - LAG * 24
        wins = {}
        for f in DFAMS:
            h = ctx["H"]["win"][f].get(ctx["keyf"][f](c))
            if h is None:
                wins[f] = None; continue
            tk, cum = h; te = t_end
            if recent and tk[-1] < te:
                te = tk[-1] + 1e-6
            a, b = window(tk, te, WIN); wins[f] = (b - a, cum, a, b)
        acc = None
        if cv is not None:
            h = ctx["H"]["acc"].get(ctx["keyf"]["assigner"](c))
            if h is not None:
                tk, cum = h; te = t_end
                if recent and tk[-1] < te:
                    te = tk[-1] + 1e-6
                a, b = window(tk, te, ACC_WIN); acc = (b - a, cum, a, b)
        kcl = ctx["kcls"].get(c, "none") if fam == "kernel" else None
        cvec = [len(ctx["desc"][c]), ctx["nsec"].get(c, 0), float(nsim[0]), psim, float(int((ctx["pub"].get(c) or "0")[:4] or 0))]
        cats = [ctx["top_src"].get(ctx["meta"].get(c, ("", ""))[0], 60), ctx["top_cwe"].get(ctx["meta"].get(c, ("", "none"))[1], 60), ctx["top_fam"].get(fam, 30)]
        for mi, m in enumerate(M):
            p = np.asarray(pr[m], float); ent = float(-(p * np.log(np.clip(p, 1e-12, 1))).sum()); order = np.argsort(-p)
            vote = collections.defaultdict(float)
            for wk, j in zip(w, nix):
                vote[pool_gold[j][mi]] += wk / ws
            for j, x in enumerate(VALUES[m]):
                if not (p[j] >= PMIN or j == top[m]):
                    continue
                row = [p[j], math.log(max(p[j], 1e-12)), int(np.where(order == j)[0][0]), float(p[top[m]] - p[j]), int(j == top[m]), ent] + cctx
                row += [1, int(cv[mi] == x)] if cv is not None else [0, -1]
                row += [vote.get(x, 0.0), int(pool_gold[nix[0]][mi] == x), int(pool_gold[pj][mi] == x) if pj is not None else -1]
                for kind in FAMS:
                    st = FS["all"][kind].get(fam_key(c, ctx["meta"], ctx["prod"], kind))
                    row += [st[1][mi].get(x, 0) / st[0], math.log(st[0])] if st else [nan, nan]
                for kind in FAMS:
                    st = FS["rec"][kind].get(fam_key(c, ctx["meta"], ctx["prod"], kind)); sa = FS["all"][kind].get(fam_key(c, ctx["meta"], ctx["prod"], kind))
                    if st:
                        sh = st[1][mi].get(x, 0) / st[0]; row += [sh, math.log(st[0]), sh - sa[1][mi].get(x, 0) / sa[0] if sa else nan]
                    else:
                        row += [nan, nan, nan]
                for f in DFAMS:
                    wv = wins[f]
                    if wv is None:
                        row += [nan, 0.0]; continue
                    n, cum, a, b = wv; row += [float(cum[m][x][b] - cum[m][x][a]) / n if n >= DMIN_N else nan, math.log1p(n)]
                if acc is not None:
                    n, cum, a, b = acc; rate = float(cum[m][b] - cum[m][a]) / n if n >= DMIN_N else nan
                    row += [math.log1p(n), rate, (rate if cv[mi] == x else 1 - rate) if not math.isnan(rate) else nan]
                else:
                    row += [nan, nan, nan]
                if kcl is not None:
                    kn = KT[0].get(kcl, 0); row += [KT[1][kcl][mi].get(x, 0) / kn if kn >= SPEC_MIN_N else nan, math.log1p(kn)]
                else:
                    row += [nan, nan]
                row += cvec + cats
                X.append(row); y.append(int(gold_c[mi] == x) if gold_c else -1); gi.append(i); mi_.append(mi); val.append(x)
    X = np.asarray(X, np.float32)
    if X.shape[1] != len(COLS):
        raise SystemExit(f"rows of {X.shape[1]} columns, expected {len(COLS)}")
    return X, np.asarray(y, np.int8), np.asarray(gi, np.int64), np.asarray(mi_, np.int8), np.asarray(val)


def _rows_chunk(k):
    a, b = _W["bounds"][k]; X, y, gi, mi, val = rows_for(_W["ids"][a:b], _W["probs"], _W["ctx"], _W["recent"])
    return k, X, y, gi + a, mi, val


def rows_for_par(ids, probs, ctx, recent):
    """rows_for over contiguous chunks of ids on forked workers (one per physical core), joined in order -- the same arrays"""
    P = cpu_layout.physical_cores()
    if P < 2 or len(ids) < 2000 or mp.current_process().daemon:
        return rows_for(ids, probs, ctx, recent)
    nch = min(len(ids), P * 4); e = np.linspace(0, len(ids), nch + 1).astype(np.int64)
    _W.update(ids=ids, probs=probs, ctx=ctx, recent=recent, bounds=list(zip(e[:-1], e[1:]))); parts = [None] * nch
    pool = fork_pool(P)
    try:
        for r in pool.imap_unordered(_rows_chunk, range(nch)):
            parts[r[0]] = r[1:]
        pool.close(); pool.join()
    finally:
        pool.terminate(); _W.clear()
    return tuple(np.concatenate([p[j] for p in parts]) for j in range(5))


def decide(gi, mi, val, pb, pr, ids):
    """per CVE and metric: pick = top ranker score; confidence = binary probability of the pick"""
    out = collections.defaultdict(dict)
    key = gi.astype(np.int64) * 8 + mi
    o = np.lexsort((-pr, key)); first = np.r_[True, key[o][1:] != key[o][:-1]]
    for r in o[first]:
        out[ids[gi[r]]][M[mi[r]]] = (str(val[r]), float(pb[r]))
    return out
