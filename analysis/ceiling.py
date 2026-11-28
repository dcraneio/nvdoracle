#!/usr/bin/env python3
"""No-model ceiling on NVD's CVSS 3.1 labels.

Usage:
  PYTHONPATH=<repo root> python3 analysis/ceiling.py formula    <labels.jsonl.gz> <out_dir>
  PYTHONPATH=<repo root> python3 analysis/ceiling.py groups     <labels.jsonl.gz> <out_dir>
  PYTHONPATH=<repo root> python3 analysis/ceiling.py similarity <labels.jsonl.gz> <out_dir>

formula    NVD's published baseScore and baseSeverity against the v3.1 equations applied
           to NVD's own vector.
groups     Level 1 (exact description after whitespace normalization) and level 2 (masked
           template, rules in MASK below). For every group of >= 2 CVEs: the best exact-vector
           agreement any description-only model could reach (each group answered with its
           most common vector), the share of groups with more than one vector, per-metric and
           severity equivalents, and pair disagreement split by the gap between published
           dates. Also writes per-rule masking counts and examples, and sample inconsistent
           groups, for inspection before any figure is quoted.
similarity Level 3: MinHash (128 permutations, word 3-shingles, lowercased raw text) with
           LSH banding (32 bands x 4 rows) for candidate pairs. Buckets larger than
           BUCKET_CAP are down-sampled with a fixed seed (reported). Pairs with identical
           text are excluded (level 1 covers them). Reports agreement by estimated Jaccard bin.

The vector compared is the eight base metrics (the "CVSS:3.x/" prefix is dropped).
Every output carries this script's sha256 and the input's sha256.
"""
import collections, datetime, gzip, hashlib, itertools, json, os, random, re, signal, sys

from analysis import cvss31  # repo root on PYTHONPATH
from analysis.forkpool import fork_map

SEED = 20260926
BUCKET_CAP = 300
PAIR_SAMPLE_PER_GROUP = 2000

MASK = [  # (name, pattern, replacement), applied in order
    ("url", r"https?://\S+", " <URL> "),
    ("cve_id", r"\bCVE-\d{4}-\d{4,}\b", " <CVE> "),
    ("quoted", r"(?<![\w])(?:'[^'\n]{1,120}'|\"[^\"\n]{1,120}\"|`[^`\n]{1,120}`)(?![\w])", " <Q> "),
    ("path", r"(?:[A-Za-z]:)?(?:[\\/][\w.\-~%]+){2,}", " <PATH> "),
    ("filename", r"\b[\w\-]+\.(?:php|asp|aspx|jsp|cgi|js|html?|py|pl|cfm|do|action|dll|exe|sys|so|sh|xml|json)\b", " <FILE> "),
    ("hex", r"\b0x[0-9a-fA-F]+\b", " <HEX> "),
    ("version", r"\b[vV]?\d+(?:[._]\d+)+(?:[-_.]?[A-Za-z0-9]+)*\b", " <VER> "),
    ("number", r"\b\d+\b", " <NUM> "),
]
MASK_RE = [(n, re.compile(p), r) for n, p, r in MASK]
STOP = {"flag": False}


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def load(p):
    rows = [json.loads(l) for l in gzip.open(p, "rt", encoding="utf-8")]
    for r in rows:
        r["v"] = cvss31.canon(r["vector"])
        r["m"] = cvss31.parse(r["vector"])
    return rows


def header(inp):
    return {"generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "script_sha256": sha(__file__), "cvss31_sha256": sha(cvss31.__file__),
            "input": inp, "input_sha256": sha(inp)}


def norm1(t):
    return re.sub(r"\s+", " ", t).strip()


def mask(t, stats=None, examples=None):
    for name, rx, rep in MASK_RE:
        new, k = rx.subn(rep, t)
        if k and stats is not None:
            stats[name] += 1
            if len(examples[name]) < 5:
                examples[name].append({"before": t[:300], "after": new[:300]})
        t = new
    return re.sub(r"\s+", " ", t).strip().lower()


def mask_many(texts, chunk=8192):
    """[mask(t) for t in texts], chunks in worker processes."""
    return [m for part in fork_map(lambda k: [mask(t) for t in texts[k * chunk:(k + 1) * chunk]], (len(texts) + chunk - 1) // chunk) for m in part]


def year(r):
    return int(r["published"][:4])


def gap_bucket(a, b):
    g = abs(year(a) - year(b))
    return "same_year" if g == 0 else "1-2_years" if g <= 2 else "3+_years"


def summarize(groups, n_total):
    rng = random.Random(SEED)
    g2 = [g for g in groups.values() if len(g) >= 2]
    items = sum(len(g) for g in g2)
    modal = sum(collections.Counter(r["v"] for r in g).most_common(1)[0][1] for g in g2)
    per_metric = {m: sum(collections.Counter(r["m"][m] for r in g).most_common(1)[0][1] for g in g2) / items
                  for m in cvss31.METRICS} if items else {}
    sev = sum(collections.Counter(r["severity"] for r in g).most_common(1)[0][1] for g in g2) / items if items else None
    incons = sum(len({r["v"] for r in g}) > 1 for g in g2)
    pairs_total = pairs_same = 0
    gaps = collections.defaultdict(lambda: [0, 0])
    for g in g2:
        c = collections.Counter(r["v"] for r in g)
        pairs_total += len(g) * (len(g) - 1) // 2
        pairs_same += sum(k * (k - 1) // 2 for k in c.values())
        allp = len(g) * (len(g) - 1) // 2
        it = itertools.combinations(g, 2) if allp <= PAIR_SAMPLE_PER_GROUP else (
            tuple(rng.sample(g, 2)) for _ in range(PAIR_SAMPLE_PER_GROUP))
        for a, b in it:
            x = gaps[gap_bucket(a, b)]; x[0] += 1; x[1] += a["v"] != b["v"]
    sizes = sorted((len(g) for g in g2), reverse=True)
    return {"groups_ge2": len(g2), "items_in_groups": items, "share_of_labeled": round(items / n_total, 4),
            "largest_groups": sizes[:10],
            "groups_with_more_than_one_vector": incons,
            "share_groups_inconsistent": round(incons / len(g2), 4) if g2 else None,
            "ceiling_exact_vector": round(modal / items, 4) if items else None,
            "ceiling_per_metric": {k: round(v, 4) for k, v in per_metric.items()},
            "ceiling_severity": round(sev, 4) if sev is not None else None,
            "pairs_total": pairs_total, "pair_agreement_exact_vector": round(pairs_same / pairs_total, 4) if pairs_total else None,
            "pair_disagreement_by_published_gap": {k: {"pairs": v[0], "disagree": round(v[1] / v[0], 4)} for k, v in sorted(gaps.items())},
            "ceiling_excluding_largest_10_groups": _ceil_excl(g2, 10)}


def _ceil_excl(g2, k):
    g = sorted(g2, key=len, reverse=True)[k:]
    items = sum(len(x) for x in g)
    modal = sum(collections.Counter(r["v"] for r in x).most_common(1)[0][1] for x in g)
    return round(modal / items, 4) if items else None


def samples(groups, k=15):
    rng = random.Random(SEED)
    inc = [g for g in groups.values() if len(g) >= 2 and len({r["v"] for r in g}) > 1]
    out = []
    for g in rng.sample(inc, min(k, len(inc))):
        c = collections.Counter(r["v"] for r in g)
        ex = []
        for v, _ in c.most_common(3):
            r = next(x for x in g if x["v"] == v)
            ex.append({"id": r["id"], "published": r["published"][:10], "vector": v, "desc": r["desc"][:400]})
        out.append({"size": len(g), "vector_counts": dict(c.most_common()), "examples": ex})
    return out


def cmd_formula(inp, out):
    rows = load(inp)
    score_mis, sev_mis, ex = 0, 0, []
    for r in rows:
        s = cvss31.base_score(r["vector"])
        bad_s, bad_v = s != r["score"], cvss31.severity(r["score"]) != r["severity"]
        score_mis += bad_s; sev_mis += bad_v
        if (bad_s or bad_v) and len(ex) < 50:
            ex.append({"id": r["id"], "vector": r["vector"], "nvd_score": r["score"], "computed": s,
                       "nvd_severity": r["severity"]})
    res = header(inp) | {"labeled": len(rows), "score_mismatch": score_mis, "severity_band_mismatch_vs_nvd_score": sev_mis,
                         "vector_prefix": dict(collections.Counter(r["vector"].split("/")[0] for r in rows)),
                         "examples": ex}
    json.dump(res, open(os.path.join(out, "formula.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != "examples"}, indent=1))


def cmd_groups(inp, out):
    rows = load(inp)
    # mask() in worker processes over chunks of rows; each chunk returns its masked texts, the rules that fired per row and its
    # own first five examples per rule. Replaying the firings in row order rebuilds the same counts, the same first five
    # examples per rule and the same key order as one pass over the rows.
    CH = 8192
    def mask_chunk(k):
        st, ex, out, fired = collections.Counter(), collections.defaultdict(list), [], []
        for r in rows[k * CH:(k + 1) * CH]:
            before = collections.Counter(st); out.append(mask(r["desc"], st, ex)); fired.append([n for n, _, _ in MASK if st[n] > before[n]])
        return out, fired, dict(ex)
    parts = fork_map(mask_chunk, (len(rows) + CH - 1) // CH)
    if STOP["flag"]:
        raise SystemExit(130)
    stats, examples = collections.Counter(), collections.defaultdict(list)
    masked = []
    for out_, fired, ex in parts:
        used = collections.Counter(); masked += out_
        for names in fired:
            for name in names:
                stats[name] += 1
                if len(examples[name]) < 5:
                    examples[name].append(ex[name][used[name]])
                used[name] += 1
    g1, g2 = collections.defaultdict(list), collections.defaultdict(list)
    for r, m in zip(rows, masked):
        g1[norm1(r["desc"])].append(r)
        g2[m].append(r)
    l1, l2 = summarize(g1, len(rows)), summarize(g2, len(rows))
    res = header(inp) | {"labeled": len(rows), "level1_exact_text": l1, "level2_masked_template": l2,
                         "mask_rules": [{"name": n, "pattern": p, "replacement": r.strip()} for n, p, r in MASK],
                         "mask_descriptions_changed_by_rule": dict(stats)}
    json.dump(res, open(os.path.join(out, "groups.json"), "w", encoding="utf-8"), indent=1)
    json.dump({"mask_examples": examples, "level1_inconsistent_samples": samples(g1),
               "level2_inconsistent_samples": samples(g2)},
              open(os.path.join(out, "groups_samples.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k not in ("mask_rules",)}, indent=1))


def _within_group_pairs(order, starts, sizes):
    """All (x, y), x < y, within each group: order holds the members grouped and ascending; starts/sizes index the groups."""
    import numpy as np
    pos_in = np.arange(order.size) - np.repeat(starts, sizes)           # position of each member inside its group
    cnt = np.repeat(sizes, sizes) - 1 - pos_in                          # partners after it in the group
    total = int(cnt.sum()); left = np.repeat(np.arange(order.size), cnt)
    right = left + 1 + (np.arange(total) - np.repeat(np.cumsum(cnt) - cnt, cnt))
    return order[left], order[right]


def cmd_similarity(inp, out):
    import numpy as np
    rows = load(inp); n = len(rows)
    P, BANDS, ROWS = (1 << 61) - 1, 32, 4
    rs = np.random.RandomState(SEED)
    a = rs.randint(1, 1 << 31, size=128).astype(np.uint64); b = rs.randint(0, 1 << 31, size=128).astype(np.uint64)
    # MinHash per row: min over its shingle hashes h of (h * a + b) mod 4294967311 (uint64; h < 2^32, a < 2^31, so no overflow),
    # one reduceat per chunk of rows, chunks in worker processes. Every row has at least one shingle.
    def sig_chunk(k):
        hs, lens = [], []
        for r in rows[k * 4096:(k + 1) * 4096]:
            w = re.findall(r"\w+", r["desc"].lower())
            sh = {" ".join(w[j:j + 3]) for j in range(max(1, len(w) - 2))}
            hs.extend(int.from_bytes(hashlib.blake2b(x.encode(), digest_size=4).digest(), "little") for x in sh); lens.append(len(sh))
        V = (np.outer(np.array(hs, dtype=np.uint64), a) + b) % np.uint64(4294967311)
        return np.minimum.reduceat(V, np.r_[0, np.cumsum(lens)[:-1]], axis=0).astype(np.uint32)
    sig = np.concatenate(fork_map(sig_chunk, (n + 4095) // 4096)) if n else np.zeros((0, 128), dtype=np.uint32)
    if STOP["flag"]:
        raise SystemExit(130)
    rng = random.Random(SEED)
    capped, capped_members = 0, 0
    tcode = {}; tid = np.array([tcode.setdefault(norm1(r["desc"]), len(tcode)) for r in rows])  # equal id <=> equal text
    cand = []
    for band in range(BANDS):
        if STOP["flag"]:
            raise SystemExit(130)
        keys = np.ascontiguousarray(sig[:, band * ROWS:(band + 1) * ROWS]).view(np.dtype((np.void, 4 * ROWS))).ravel()
        _, first, inv, size = np.unique(keys, return_index=True, return_inverse=True, return_counts=True)
        order = np.argsort(inv, kind="stable")                           # members grouped by bucket, ascending inside each
        starts = np.r_[0, np.cumsum(size)[:-1]]
        gm = (size >= 2) & (size <= BUCKET_CAP)                         # buckets of 2..BUCKET_CAP members, all pairs
        x, y = _within_group_pairs(order[np.repeat(gm, size)], np.r_[0, np.cumsum(size[gm])[:-1]], size[gm])
        cand.append(x * n + y)
        # buckets over the cap, in first-appearance order (the order the original dict met them), each sampled with the seeded rng
        for g in sorted(np.flatnonzero(size > BUCKET_CAP).tolist(), key=lambda g: first[g]):
            capped += 1; capped_members += int(size[g])
            m = sorted(rng.sample(order[starts[g]:starts[g] + size[g]].tolist(), BUCKET_CAP))
            x, y = _within_group_pairs(np.array(m), np.zeros(1, np.int64), np.array([len(m)]))
            cand.append(x * n + y)
    cand = np.unique(np.concatenate(cand)); X, Y = cand // n, cand % n; keep = tid[X] != tid[Y]; X, Y = X[keep], Y[keep]
    def codes(vals):
        c = {}; return np.array([c.setdefault(v, len(c)) for v in vals])
    same = {"vector": codes(r["v"] for r in rows), "severity": codes(r["severity"] for r in rows), **{m: codes(r["m"][m] for r in rows) for m in cvss31.METRICS}}
    j = np.concatenate([(sig[X[k:k + 500000]] == sig[Y[k:k + 500000]]).mean(1) for k in range(0, len(X), 500000)]) if len(X) else np.zeros(0)
    eq = {k: v[X] == v[Y] for k, v in same.items()}
    bins = [0.5, 0.6, 0.7, 0.8, 0.9, 0.95]
    acc = {}
    for t in bins:
        sel = j >= t; acc[t] = {"pairs": int(sel.sum()), **{k: int(eq[k][sel].sum()) for k in ["vector", "severity"] + cvss31.METRICS}}
    table = {">=%.2f" % t: ({"pairs": s["pairs"], "agree_exact_vector": round(s["vector"] / s["pairs"], 4),
                              "agree_severity": round(s["severity"] / s["pairs"], 4),
                              "agree_per_metric": {m: round(s[m] / s["pairs"], 4) for m in cvss31.METRICS}}
                             if s["pairs"] else {"pairs": 0}) for t, s in acc.items()}
    res = header(inp) | {"labeled": len(rows), "permutations": 128, "bands": BANDS, "rows_per_band": ROWS,
                         "shingle": "word 3-gram, lowercased raw description",
                         "bucket_cap": BUCKET_CAP, "buckets_capped": capped, "members_in_capped_buckets": capped_members,
                         "candidate_pairs_excluding_identical_text": int(len(X)), "by_estimated_jaccard": table}
    json.dump(res, open(os.path.join(out, "similarity.json"), "w", encoding="utf-8"), indent=1)
    print(json.dumps(res, indent=1))


def main():
    signal.signal(signal.SIGINT, lambda *x: STOP.__setitem__("flag", True))
    if len(sys.argv) != 4 or sys.argv[1] not in ("formula", "groups", "similarity"):
        raise SystemExit(__doc__)
    os.makedirs(sys.argv[3], exist_ok=True)
    {"formula": cmd_formula, "groups": cmd_groups, "similarity": cmd_similarity}[sys.argv[1]](sys.argv[2], sys.argv[3])


if __name__ == "__main__":
    main()
