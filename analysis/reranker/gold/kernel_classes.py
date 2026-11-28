"""Linux kernel CVEs: stated bug class vs NVD's C/I/A (2026-10-09 as analysis/kernel_cia_classes.py; speed work
2026-10-24; the spec-feature stage reads its per-CVE classes).

Kernel CVE = meta source is the kernel.org CNA. Text = CVE description (the commit message for kernel CVEs) + the CVE's reference
sections of stage 'kernel' (stable commits) from the sections facts file. Bug-class patterns (CLASSES, case-insensitive) are searched in
that text; a CVE's class is the first matching class in PRIORITY order (most severe first); all matches are kept in the per-CVE file.
Matching: when the text has no character for which lower-case matching differs from re.IGNORECASE (all-ASCII text; non-ASCII characters
are checked one by one, _safe_char), the lower-cased patterns run case-sensitively on the lower-cased text; otherwise the patterns run
with re.IGNORECASE. Both give the same matches.
Reported: coverage by publication year, class counts, NVD (C, I, A) per class (overall and by year), the class -> (C, I, A) reading most
common on train; with --picks (a reranker per-CVE file with gold_vec, pick_vec, gold_idx, pick), that reading against the picks on val.
Writes OUT_JSON and OUT_JSON with _cves.jsonl.gz (per kernel CVE: id, split, year, class, all classes, gold C/I/A).
classify (scoring, no split or NVD vector needed; added 2026-10-26 so score.sh computes the classes as a stage): per kernel CVE of the
PREDS file (encoder predictions) found in LABELS, the same class from the same text -> OUT_CVES (id, year, class, classes).
Usage: python analysis/reranker/gold/kernel_classes.py OUT_JSON LABELS META SPLIT SECTIONS_FACTS [--picks PER_CVE_RERANK]
       python analysis/reranker/gold/kernel_classes.py classify OUT_CVES PREDS LABELS META SECTIONS_FACTS"""
import collections, gzip, hashlib, json, os, re, sys

from analysis.reranker.gold import secfacts
import multiprocessing as mp

import numpy as np

from analysis.reranker.gold import cpu_layout
from analysis.reranker.gold.common import KERNEL, M, fork_pool, jsonl, jsonl_want

CLASSES = {
    "use_after_free": r"use[- ]after[- ]free|\bUAF\b",
    "double_free": r"double[- ]free",
    "oob_write": r"out[- ]of[- ]bounds write|write of size \d+|buffer overflow|heap[- ]overflow|stack[- ]overflow|overwrit|memory corruption",
    "info_leak": r"kernel[- ]infoleak|uninit[- ]value|KMSAN|uninitiali[sz]ed (memory|data|variable|value|stack)|info(rmation)? leak|leak(s|ing|ed)? (kernel |uninitiali[sz]ed )?(memory|stack|heap|data|pointer|address)",
    "oob_read": r"out[- ]of[- ]bounds|read of size \d+|slab-out-of-bounds|over-?read|buffer overread",
    "null_deref": r"null[- ]pointer dereference|null-ptr-deref|NULL (pointer )?deref|dereferenc\w* (a )?NULL",
    "bug_on": r"kernel BUG at|BUG_ON|\bBUG:",
    "warning": r"WARNING:|WARN_ON|\bWARN\(",
    "mem_leak": r"memory leak|memleak|kmemleak|refcount leak|reference leak|resource leak|leaks? (a |the )?(memory|reference|refcount)",
    "deadlock_hang": r"deadlock|circular locking|hung task|soft lockup|hard lockup|rcu stall|infinite loop|livelock|lock(ed)? up",
    "divide_error": r"divide error|division by zero|divide[- ]by[- ]zero",
    "crash_generic": r"kernel panic|\bpanic\b|\bcrash|\boops\b|general protection fault",
}
PRIORITY = list(CLASSES)
RX = {k: re.compile(v, re.I) for k, v in CLASSES.items()}
# Lower-case path. For a character c, re.IGNORECASE matching of these ASCII patterns equals case-sensitive matching of the lower-cased
# pattern on c.lower() when c is ASCII, or when c.lower() is one non-ASCII character, c does not fold to an ASCII letter, digit or
# underscore, and c and c.lower() agree on \w and \d (which also fixes \b). This needs patterns without upper-case escapes (\B \D \S \W).
if any(re.search(r"\\[A-Z]", v) for v in CLASSES.values()):
    raise SystemExit("kernel_classes: a class pattern holds an upper-case escape, which the lower-case path cannot take")
RXL = {k: re.compile(v.lower()) for k, v in CLASSES.items()}
_SAFE = {}


def _safe_char(c):
    s = _SAFE.get(c)
    if s is None:
        lc = c.lower()
        s = _SAFE[c] = (len(lc) == 1 and not lc.isascii() and not re.match(r"(?i)[a-z0-9_]", c)
                        and bool(re.match(r"\w", c)) == bool(re.match(r"\w", lc)) and bool(re.match(r"\d", c)) == bool(re.match(r"\d", lc)))
    return s


def classes_of(t):
    if t.isascii() or all(_safe_char(ch) for ch in set(t) if not ch.isascii()):
        tl = t.lower()
        return [k for k in PRIORITY if RXL[k].search(tl)]
    return [k for k in PRIORITY if RX[k].search(t)]


def cia_vector(s):
    """vector string -> {metric: value}"""
    return dict(zip(M, (x.split(":")[1] if ":" in x else x for x in s.split("/") if not x.startswith("CVSS"))))


def cia(v):
    return "/".join(v[m] for m in ("C", "I", "A"))


def summ(cn):
    n = sum(cn.values())
    beyond = sum(v for k, v in cn.items() if k.split("/")[0] != "N" or k.split("/")[1] != "N")
    return {"n": n, "H/H/H": round(cn["H/H/H"] / n, 3), "N/N/H": round(cn["N/N/H"] / n, 3), "H/N/H": round(cn["H/N/H"] / n, 3),
            "C_or_I_impact": round(beyond / n, 3), "top": cn.most_common(5)}


_KW = {}  # state the forked classify workers read


def _cls_chunk(k):
    lo, hi = _KW["bounds"][k]
    return k, [classes_of("\n".join(_KW["text"][c])) for c in _KW["ids"][lo:hi]]


def classes_all(ids, text):
    """classes_of for every id, on forked workers over contiguous chunks (one process when few), in ids order"""
    P = cpu_layout.physical_cores()
    if P < 2 or len(ids) < 200 or mp.current_process().daemon:
        return [classes_of("\n".join(text[c])) for c in ids]
    nch = min(len(ids), P * 4); e = np.linspace(0, len(ids), nch + 1).astype(np.int64)
    _KW.update(ids=ids, text=text, bounds=list(zip(e[:-1], e[1:]))); parts = [None] * nch
    pool = fork_pool(P)
    try:
        for k, r in pool.imap_unordered(_cls_chunk, range(nch)):
            parts[k] = r
        pool.close(); pool.join()
    finally:
        pool.terminate(); _KW.clear()
    return [x for p in parts for x in p]


def classify(argv):
    OUT, PREDS, LAB, META, SEC = argv
    want = {r["id"] for r in jsonl(PREDS)}; kern = {r["id"] for r in jsonl_want(META, want) if r["id"] in want and r.get("source") == KERNEL}
    year, text = {}, {}
    for r in jsonl_want(LAB, kern):
        if r["id"] in kern:
            year[r["id"]] = str(r.get("published") or "")[:4]; text[r["id"]] = [r["desc"]]
    for c, ts_ in secfacts.stage_texts(SEC, "kernel", set(text)).items():
        text[c].extend(ts_)
    ids = sorted(text); found_all = classes_all(ids, text)
    with gzip.open(OUT, "wt") as fo:
        for c, found in zip(ids, found_all):
            fo.write(json.dumps({"id": c, "year": year[c], "class": found[0] if found else "none", "classes": found}) + "\n")
    print(json.dumps({"kernel_cves": len(text), "out": OUT}))


def main(argv):
    picks_file = None
    if "--picks" in argv:
        i = argv.index("--picks"); picks_file = argv[i + 1]; argv = argv[:i] + argv[i + 2:]
    OUT, LAB, META, SPLIT, SEC = argv
    with open(SPLIT) as f:
        sp = json.load(f)["ids"]
    split_of = {c: k for k in ("train", "val") for c in sp[k]}
    kern = {r["id"] for r in jsonl(META) if r["id"] in split_of and r.get("source") == KERNEL}
    gold, year, text = {}, {}, {}
    for r in jsonl(LAB):
        if r["id"] in kern:
            gold[r["id"]] = cia(cia_vector(r["vector"])); year[r["id"]] = str(r.get("published") or "")[:4]; text[r["id"]] = [r["desc"]]
    nsec = collections.Counter()
    for c, ts_ in secfacts.stage_texts(SEC, "kernel", set(gold)).items():
        text[c].extend(ts_); nsec[c] += len(ts_)
    cls, allc = {}, {}
    for c, ts_ in text.items():
        found = classes_of("\n".join(ts_)); allc[c] = found; cls[c] = found[0] if found else "none"
    # coverage and per-class distributions
    cov = collections.defaultdict(collections.Counter); dist = collections.defaultdict(collections.Counter)
    dist_y = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
    for c in gold:
        for y in (year[c], "all"):
            cov[y]["kernel_cves"] += 1; cov[y]["with_class"] += cls[c] != "none"; cov[y]["with_kernel_section"] += nsec[c] > 0
        dist[cls[c]][gold[c]] += 1; dist_y[cls[c]][year[c]][gold[c]] += 1
    per_class = {k: summ(v) for k, v in sorted(dist.items(), key=lambda kv: -sum(kv[1].values()))}
    per_class_year = {k: {y: summ(v) for y, v in sorted(ys.items()) if sum(v.values()) >= 50} for k, ys in dist_y.items()}
    # reading learned on train, scored on val against the picks
    tr_dist = collections.defaultdict(collections.Counter)
    for c in gold:
        if split_of[c] == "train":
            tr_dist[cls[c]][gold[c]] += 1
    reading = {k: v.most_common(1)[0][0] for k, v in tr_dist.items() if k != "none"}
    picks = {}
    for r in (jsonl(picks_file) if picks_file else ()):
        if r["id"] in gold:
            g, p = cia_vector(r["gold_vec"]), cia_vector(r["pick_vec"])
            picks[r["id"]] = (cia(p), r["gold_idx"] >= 0 and r["gold_idx"] != r["pick"] and cia(g) != cia(p))
    sc = collections.defaultdict(collections.Counter)
    for c, (pk, inb) in picks.items():
        k = cls[c]
        for grp in (["val_all"] + (["val_bucket"] if inb else [])):
            s = sc[grp]; s["n"] += 1; s["pick_right"] += pk == gold[c]
            if k in reading:
                s["with_class"] += 1; s["reading_right"] += reading[k] == gold[c]; s["pick_right_with_class"] += pk == gold[c]
                s["reading_right_pick_wrong"] += reading[k] == gold[c] and pk != gold[c]; s["pick_right_reading_wrong"] += pk == gold[c] and reading[k] != gold[c]
            sk = sc[f"{grp}|{k}"]; sk["n"] += 1; sk["pick_right"] += pk == gold[c]; sk["reading_right"] += reading.get(k) == gold[c]
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    res = {"script_sha256": own, "inputs": [LAB, META, SPLIT, SEC] + ([picks_file] if picks_file else []),
           "classes": CLASSES, "priority": PRIORITY, "kernel_cves": len(gold),
           "kernel_cves_by_split": dict(collections.Counter(split_of[c] for c in gold)),
           "coverage_by_year": {y: dict(v) for y, v in sorted(cov.items())}, "class_counts": dict(collections.Counter(cls.values()).most_common()),
           "per_class_nvd_cia": per_class, "per_class_by_year": per_class_year,
           "reading_from_train": reading, "val_scoring": {k: dict(v) for k, v in sorted(sc.items())}}
    with open(OUT, "w") as f:
        json.dump(res, f, indent=1)
    with gzip.open(OUT.replace(".json", "_cves.jsonl.gz"), "wt") as fo:
        for c in sorted(gold):
            fo.write(json.dumps({"id": c, "split": split_of[c], "year": year[c], "class": cls[c], "classes": allc[c], "gold_cia": gold[c]}) + "\n")
    print(json.dumps({k: res[k] for k in ("kernel_cves", "kernel_cves_by_split", "coverage_by_year", "class_counts", "reading_from_train")}, indent=1))
    for k, v in per_class.items():
        print(k, {x: v[x] for x in ("n", "H/H/H", "N/N/H", "H/N/H", "C_or_I_impact")}, v["top"][:3])
    for k in ("val_all", "val_bucket"):
        print(k, dict(sc.get(k, {})))


if __name__ == "__main__":
    classify(sys.argv[2:]) if sys.argv[1:2] == ["classify"] else main(sys.argv[1:])
