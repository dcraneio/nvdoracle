"""Sections facts: everything the reranker reads from the reference-sections file, taken in one pass (2026-10-24).

The table, kernel classes, spec features and both scorers read these facts from SECTIONS.secfacts.pkl instead of each parsing the
sections file (refs-sections-20261014-gold: 1,079,072 rows, 1.955 GB of text). Per CVE, over the whole file, in file order:
  prod       the cvelist row's 'Affected:' product: re.search(r"^Affected:\\s*(.+?):", text, re.M), group stripped, lower-cased,
             whitespace runs -> one space; when a CVE has several cvelist rows with a match, the last one wins
  nsec       number of rows whose stage is not 'cvelist'
  kernel     texts of the rows with stage 'kernel', file order
  wordfence  texts of the rows with stage 'wordfence', file order
Only rows of those three stages are parsed in full (json); for every other row the cve id and stage are read from the line prefix
{"cve": "<id>", "stage": "<stage>" when it matches exactly (no quote or backslash inside), else the line is parsed in full.
SECTIONS may also be a corpus release folder (release/corpus/build.py: text.parquet + pointers.parquet, every row of the sections
file in one of the two, with its line number 'row'). The facts are then read from the release in row order: products from the
cvelist text rows, kernel and Wordfence texts from their text rows, the section count from every non-cvelist row of either file.
The four fields come out equal to the sections file's, in the same order (needs pyarrow).
Readers: prod_nsec(path, want), stage_texts(path, stage, want) on a *.secfacts.pkl.
Usage: python analysis/reranker/gold/secfacts.py SECTIONS_JSONL_GZ|RELEASE_DIR OUT.secfacts.pkl"""
import collections, gzip, hashlib, json, os, pickle, re, sys, time

from analysis.reranker.gold.common import sha256_file

AFF = re.compile(r"^Affected:\s*(.+?):", re.M)
PREFIX = re.compile(r'\{"cve": "([^"\\]*)", "stage": "([^"\\]*)"')
FULL = ("cvelist", "kernel", "wordfence")
_loaded = {}


def _product(text):
    m = AFF.search(text)
    return re.sub(r"\s+", " ", m.group(1).strip().lower()) if m else None


def build(sec):
    prod, nsec = {}, collections.Counter(); texts = {"kernel": collections.defaultdict(list), "wordfence": collections.defaultdict(list)}
    n = full = 0
    with gzip.open(sec, "rt", encoding="utf-8") as f:
        for line in f:
            n += 1; m = PREFIX.match(line)
            if m and m.group(2) not in FULL:
                nsec[m.group(1)] += 1; continue
            r = json.loads(line); full += 1; c, st = r["cve"], r["stage"]
            if st == "cvelist":
                p = _product(r["text"])
                if p is not None:
                    prod[c] = p
            else:
                nsec[c] += 1
                if st in texts:
                    texts[st][c].append(r["text"])
    return {"rows": n, "rows_parsed_in_full": full, "prod": prod, "nsec": dict(nsec), "kernel": dict(texts["kernel"]), "wordfence": dict(texts["wordfence"])}


def build_release(rel):
    """The same facts from a corpus release folder, rows merged back into sections-file order by 'row'."""
    import pyarrow.parquet as pq
    T = pq.read_table(os.path.join(rel, "text.parquet"), columns=["row", "cve", "source", "text"]).to_pydict()
    P = pq.read_table(os.path.join(rel, "pointers.parquet"), columns=["row", "cve", "source"]).to_pydict()
    order = sorted([(r, 0, k) for k, r in enumerate(T["row"])] + [(r, 1, k) for k, r in enumerate(P["row"])])
    if [r for r, _, _ in order] != list(range(len(order))):
        raise SystemExit(f"{rel}: rows are not 0..n-1 exactly once across text.parquet and pointers.parquet")
    prod, nsec = {}, collections.Counter(); texts = {"kernel": collections.defaultdict(list), "wordfence": collections.defaultdict(list)}
    full = 0
    for _, src, k in order:
        D = T if src == 0 else P; c, st = D["cve"][k], D["source"][k]
        if st == "cvelist":
            full += 1; p = _product(T["text"][k])
            if p is not None:
                prod[c] = p
        else:
            nsec[c] += 1
            if st in texts:
                full += 1; texts[st][c].append(T["text"][k])
    return {"rows": len(order), "rows_parsed_in_full": full, "prod": prod, "nsec": dict(nsec), "kernel": dict(texts["kernel"]), "wordfence": dict(texts["wordfence"])}


def _load(path):
    if not path.endswith(".secfacts.pkl"):
        raise SystemExit(f"{path}: expected a sections facts file (*.secfacts.pkl, built by secfacts.py)")
    if path not in _loaded:
        with open(path, "rb") as f:
            _loaded[path] = pickle.load(f)
    return _loaded[path]


def prod_nsec(path, want):
    """(product {cve: str}, section count Counter) for the CVEs in want"""
    F = _load(path)
    return {c: p for c, p in F["prod"].items() if c in want}, collections.Counter({c: k for c, k in F["nsec"].items() if c in want})


def stage_texts(path, stage, want):
    """{cve: [texts of the rows with this stage ('kernel' or 'wordfence'), file order]} for the CVEs in want"""
    F = _load(path)
    return {c: list(v) for c, v in F[stage].items() if c in want}


def main(argv):
    sec, out = argv; t0 = time.time(); F = build_release(sec) if os.path.isdir(sec) else build(sec)
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    src_sha = ({n: sha256_file(os.path.join(sec, n)) for n in ("text.parquet", "pointers.parquet")} if os.path.isdir(sec) else sha256_file(sec))
    F.update(source=os.path.abspath(sec), source_sha256=src_sha, script_sha256=own)
    tmp = out + f".tmp{os.getpid()}"
    with open(tmp, "wb") as f:
        pickle.dump(F, f, protocol=5)
    os.replace(tmp, out)
    print(json.dumps({"rows": F["rows"], "rows_parsed_in_full": F["rows_parsed_in_full"], "cves_with_product": len(F["prod"]),
                      "cves_with_sections": len(F["nsec"]), "kernel_cves": len(F["kernel"]), "wordfence_cves": len(F["wordfence"]),
                      "seconds": round(time.time() - t0, 1)}), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
