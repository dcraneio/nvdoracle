r"""Independent leak audit of a cleaned view (2026-10-11). Shares no code with mask_vectors.py.
Per packet, on the final masked text (description + sections), counts:
  nvd_vector     NVD's own v3.1 vector body for that CVE, after removing all whitespace
  any_vector     any AV:x/AC:x/PR: sequence after removing whitespace
  nvd_score      NVD's base score as a number within 60 characters after cvss/score (CVSS version numbers removed first)
  any_score      any 0-10 number within 30 characters after cvss/score/severity (versions removed)
  severity       a severity word within 20 characters after cvss/score/severity
  score_beside_vector  a 0-10 number within 25 characters either side of a masked vector
  metric_table   >= 3 distinct CVSS metric labels each followed (within 25 characters) by an unmasked metric value
and writes samples of hits (up to 200 per kind; 3 per packet). Unit: CVE packets. Parallel over packets.
Structure (2026-10-12): audit_text(t) holds every check that depends only on the text, combine() adds the NVD checks for
the packet's CVE, so the store's audit layer can cache per masked text (store/audit_layer.py). The whitespace-free text is
''.join(t.split()), equal to re.sub(r"\s+", "", t) because \s and str.isspace agree on every code point.
  python3 leak_audit.py CLEAN_DIR NVD_STAGE2
"""
import collections, gzip, io, json, math, multiprocessing as mp, os, re, signal, subprocess, sys

W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44}, "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}
PRW = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def score(vec):
    m = dict(p.split(":") for p in vec.split("/")[1:])
    ru = lambda x: (lambda i: i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0)(round(x * 100000))
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    imp = 6.42 * iss if m["S"] == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    ex = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PRW[m["S"]][m["PR"]] * W["UI"][m["UI"]]
    if imp <= 0:
        return 0.0
    return ru(min(imp + ex, 10)) if m["S"] == "U" else ru(min(1.08 * (imp + ex), 10))


VER = re.compile(r"cvss\s*[:v]?\s*(?:[234]\.[01]|[234])(?![\d.])|\bv[234]\.[01]\b(?!\.\d)", re.I)
CTX = re.compile(r"cvss|score|severity", re.I)
NUM = re.compile(r"(?<![\w.\-])(10(?:\.0)?|\d(?:[.,]\d)?)(?![\w.,\-:]\d|\-\d|:\d)")
SEVW = re.compile(r"\b(critical|high|medium|moderate|low)\b", re.I)
LAB = re.compile(r"(attack vector|access vector|attack complexity|access complexity|privileges required|user interaction|scope|"
                 r"confidentiality|integrity|availability|authentication)\s*(?:impact)?\s*[:|\-]?\s*(network|adjacent|local|physical|low|high|none|"
                 r"required|unchanged|changed|partial|complete|single|multiple)\b", re.I)


NV = {}


NOISE = re.compile(r"CVE-\d{4}-\d{4,7}|\b[A-Z]{2,8}-\d{2,4}-\d+\b|\bv?\d+(?:\.\d+){2,}\b|\bv\d+(?:\.\d+)+\b|"
                   r"version[\"=:\s]+v?[\d.]+|\b\d{1,2}:\d{2}(?::\d{2})?\b|\b(?:19|20)\d{2}\b", re.I)


def strip_noise(t):
    """Audit only: drop CVE/advisory ids, multi-part versions, version= values, clock times and years, then the CVSS version
    written right after "CVSS" (2.0/3.0/3.1/4.0 only, so "CVSS 4.9" stays a score), and mask tokens."""
    t = NOISE.sub(" ", t)
    t = VER.sub("CVSS ", t)
    return t.replace("[masked]", "").replace("[CVSS vector masked]", "")


MASK_TOKENS = ("[masked]", "[CVSS vector masked]")
LABEL_WORDS = ("attack vector", "access vector", "attack complexity", "access complexity", "privileges required",
               "user interaction", "scope", "confidentiality", "integrity", "availability", "authentication")
FOLD_ODD = ("\u0130", "\u0131", "\u017f")  # characters re.I folds onto i/s that str.lower() does not


def audit_text(t):
    """Everything the audit finds in one masked text that does not depend on which CVE the packet is for (production
    rewrite 2026-10-12; same checks as the pinned versions/leak_audit_0f56926b.py). Returns
      hits      set of kinds found (any_vector, any_score, severity, score_beside_vector, metric_table)
      ex        {kind: [example, ...]} in text order, without the CVE id
      windows   [(60 characters after a cvss/score/severity anchor, example)] for the NVD-score check
      ns        the whitespace-free text when it holds "AV:" (for the NVD-vector check), else None
    Two exact gates skip work that cannot produce a hit: the noise stripping runs only when cvss/score/severity occurs
    (stripping only removes text or rewrites a CVSS version, so it cannot create an anchor), and the label scan only when
    three distinct label words occur (otherwise fewer than three labels can match)."""
    hits, ex, windows = set(), collections.defaultdict(list), []
    ns = "".join(t.split())
    has_av = "AV:" in ns
    if has_av and re.search(r"AV:[NALP]/AC:[LHM]/(?:PR|Au):", ns):
        hits.add("any_vector"); ex["any_vector"].append(ns[ns.find("AV:") - 40: ns.find("AV:") + 60])
    bare = t
    for tok in MASK_TOKENS:
        bare = bare.replace(tok, "")
    if CTX.search(bare):
        tv = strip_noise(t)
        for m in CTX.finditer(tv):
            w = tv[m.end(): m.end() + 60]
            if NUM.search(w[:30]):
                hits.add("any_score"); ex["any_score"].append(tv[max(0, m.start() - 40): m.end() + 40].replace("\n", " "))
            windows.append((w, tv[max(0, m.start() - 40): m.end() + 60].replace("\n", " ")))
            if SEVW.search(w[:20]):
                hits.add("severity"); ex["severity"].append(tv[max(0, m.start() - 40): m.end() + 40].replace("\n", " "))
    for m in re.finditer(r"\[CVSS vector masked\]", t):
        a0 = max(0, m.start() - 25)
        while a0 > 0 and not t[a0 - 1].isspace() and m.start() - a0 < 60:
            a0 -= 1
        around = t[a0:m.start()] + " | " + t[m.end():m.end() + 25]
        if NUM.search(strip_noise(around)):
            hits.add("score_beside_vector"); ex["score_beside_vector"].append(around.replace("\n", " "))
    low = t.lower()
    if sum(w_ in low for w_ in LABEL_WORDS) >= 3 or any(c in t for c in FOLD_ODD):
        labs = {m.group(1).lower() for m in LAB.finditer(t)}
        if len(labs) >= 3:
            hits.add("metric_table"); ex["metric_table"].append(len(labs))
    return hits, dict(ex), windows, (ns if has_av else None)


def combine(cve, split, per_text):
    """the packet result from its texts' audit_text results, in text order: (split, NVD-labeled, hits, examples)"""
    vec = NV.get(cve)
    sc = ("%.1f" % score(vec)) if vec else None
    body = vec.split("/", 1)[1] if vec else None
    sc_rx = re.compile(r"(?<![\d.])" + re.escape(sc) + r"(?![\d])") if sc else None
    hits, ex = set(), collections.defaultdict(list)
    for th, tex, windows, ns in per_text:
        if body and ns is not None and body in ns:
            hits.add("nvd_vector"); ex["nvd_vector"].append(cve)
        for k, v in tex.items():  # examples are kept per kind, so only the order within a kind matters: text order
            ex[k].extend((cve, e) for e in v)
        hits |= th
        if sc_rx:
            for w, e in windows:
                if sc_rx.search(w):
                    hits.add("nvd_score"); ex["nvd_score"].append((cve, e))
    return split, bool(vec), hits, {k: v[:3] for k, v in ex.items()}


def audit_packet(l):
    p = json.loads(l)
    return combine(p["cve"], p["split"], [audit_text(t) for t in [p["description"]] + [s["text"] for s in p["sections"]]])


def main(d, s2):
    with gzip.open(s2, "rt") as f:
        for l in f:
            x = json.loads(l)
            p = [v["vector"] for v in x["nvd_v31"] if v.get("type") == "Primary"] or [v["vector"] for v in x["nvd_v31"]]
            if p:
                NV[x["cve"]] = p[0]
    c = collections.Counter(); by = collections.defaultdict(collections.Counter); ex = collections.defaultdict(list)
    proc = subprocess.Popen(["pigz", "-dc", os.path.join(d, "packets_view.jsonl.gz")], stdout=subprocess.PIPE)
    pool = mp.get_context("fork").Pool(max(1, mp.cpu_count() - 2), initializer=signal.signal, initargs=(signal.SIGINT, signal.SIG_IGN))
    try:
        for sp, lab, hits, e in pool.imap_unordered(audit_packet, io.TextIOWrapper(proc.stdout, encoding="utf-8"), chunksize=64):
            c["packets"] += 1; c["packets_nvd_labeled"] += lab; by[sp]["packets"] += 1
            for h in hits:
                c[h] += 1; by[sp][h] += 1
            for k, v in e.items():
                if len(ex[k]) < 200:
                    ex[k].extend(v)
        pool.close(); pool.join()
    finally:
        pool.terminate(); pool.join(); proc.kill(); proc.wait()
    rep = {"counts": dict(c), "by_split": {k: dict(v) for k, v in by.items()}, "samples": {k: v[:200] for k, v in ex.items()}}
    json.dump(rep, open(os.path.join(d, "leak_audit.json"), "w"), indent=1)
    print(json.dumps(rep["counts"]))
    for k, v in ex.items():
        print("==", k)
        for e_ in v[:12]:
            print("  ", e_)


if __name__ == "__main__":
    main(*sys.argv[1:3])
