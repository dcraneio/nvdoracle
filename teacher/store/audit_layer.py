"""Leak audit layer of the teacher evidence store (the strong audit merged
into the existing audit and leak audit; per-text and combined).
Writes, for a rendered view:
  OUT/leak_audit.json         teacher/leak_audit.py's checks: counts, by_split and samples (as leak_audit.main over the view)
  OUT/leak_scan_strong.json   the strong classes of teacher/leak_scan.py: counts per class (as leak_scan.py --strong)
  OUT/samples_strong.jsonl    up to 40 rows per strong class, in packet order
  OUT/audit_groups.json       per row-group timings of the per-text pass
Per distinct masked text, one leakscan kernel call (teacher/store/rust/leakscan) computes leak_audit.audit_text(t) and the strong
scan's per-text classes, cached per text:
  CACHE/<key()>/part-*.parquet  th, hits, ex, windows, ns, smask, acs, anums
The combine runs in packet order and touches only packets that have a text with anything to combine; every other packet only
adds to the packet counts (exactly what leak_audit.combine gives for all-empty texts). nvd_score candidates are checked with
leak_scan.score_hits on the candidate texts.
Kernel: character tables for the Python-re-exact matchers are read off this interpreter's re module (every code point tested
against each atom with re.I, as leak_audit's patterns are compiled); the disjointness facts the hand-written matchers rely on, and
leak_audit's patterns themselves, are checked when the kernel is built (a changed pattern stops the build instead of being audited
by the old matcher). The strong classes, word classes, has_av and vector_lowercase tests are leak_scan.py's, with RE2's \\s
spelled out as [\\t\\n\\f\\r ] for Rust's regex crate; each gets one bit of the per-text mask.
Order of work: the kernel is built here and the worker pool forked while this process is small, then DuckDB builds the view's text
index and the to-do texts (cache misses, unsorted).
Usage: python teacher/store/audit_layer.py --view DIR --nvd NVD_STAGE2 --cache DIR [--out DIR (default VIEW)] [--workers N]
Ctrl+C / SIGTERM stop the run cleanly (workers ignore SIGINT; the pool is terminated in finally; partial parts are removed)."""
import argparse, collections, glob, gzip, hashlib, json, os, re, time, unicodedata
from multiprocessing import get_context

import leakscan
import pyarrow as pa, pyarrow.parquet as pq

from teacher import leak_audit as la
from teacher import leak_scan as ls
from teacher.store.storelib import parent_signals, worker_signals, write_parquet, sweep_tmp, sha8

CLASS_ORDER = ["vector_core", "vector_v3", "vector_v2", "vector_v4", "cia_run", "url_encoded_vector", "vector_no_av", "metric_words_3",
               "vector_lowercase", "nvd_vector", "nvd_score"]
ANCHOR_RX = "(?i)(?:cvss|score|severity|rating)"  # the nvd_score candidate anchor (leak_scan.NVD_SCORE_CANDIDATE without its tail)
STRONG = ([("c_" + k, "(?i)" + ls.CLASSES[k]) for k in ls.STRONG_CLASSES] + [("w_" + k, "(?i)" + v) for k, v in ls.WORDS.items()]
          + [("has_av_lit", "AV:"), ("has_av_rx", ls.HAS_AV_RX), ("vector_lowercase", ls.VLOW_RX)])
BIT = {n: i for i, (n, _) in enumerate(STRONG)}


def re2_to_rust(p):
    return p.replace("\\s", "[\\t\\n\\f\\r ]")

ALL = "".join(map(chr, range(0x110000)))
def _ranges(idx):
    out, lo, prev = [], None, None
    for c in idx:
        if lo is None: lo = prev = c
        elif c == prev + 1: prev = c
        else: out.append((lo, prev)); lo = prev = c
    if lo is not None: out.append((lo, prev))
    return out
def _tab(atom):
    return [m.start() for m in re.finditer(atom, ALL, re.I)]
ATOMS = {"d": r"\d", "w": r"\w", "s": r"\s", "az": "[A-Z]", "colv": "[:v]", "vs": r"[\"=:\s]", "d234": "[234]", "d01": "[01]",
         "sepc": r"[:|\-]", "ddot": r"[\d.]"}
# the atoms must be exactly the classes written in leak_audit's patterns
for a in ("[A-Z]", "[:v]", r"[\"=:\s]", "[234]", "[01]", r"[:|\-]", r"[\d.]"):
    assert a in la.NOISE.pattern or a in la.VER.pattern or a in la.LAB.pattern, a
assert la.NOISE.flags & re.I and la.VER.flags & re.I and la.CTX.flags & re.I and la.LAB.flags & re.I
_EXPECT = {"NOISE": r"CVE-\d{4}-\d{4,7}|\b[A-Z]{2,8}-\d{2,4}-\d+\b|\bv?\d+(?:\.\d+){2,}\b|\bv\d+(?:\.\d+)+\b|"
                    r"version[\"=:\s]+v?[\d.]+|\b\d{1,2}:\d{2}(?::\d{2})?\b|\b(?:19|20)\d{2}\b",
           "VER": r"cvss\s*[:v]?\s*(?:[234]\.[01]|[234])(?![\d.])|\bv[234]\.[01]\b(?!\.\d)", "CTX": r"cvss|score|severity",
           "LAB": r"(attack vector|access vector|attack complexity|access complexity|privileges required|user interaction|scope|"
                  r"confidentiality|integrity|availability|authentication)\s*(?:impact)?\s*[:|\-]?\s*(network|adjacent|local|physical|low|high|none|"
                  r"required|unchanged|changed|partial|complete|single|multiple)\b"}
for k, v in _EXPECT.items():
    assert getattr(la, k).pattern == v, f"leak_audit.{k} changed: the kernel matches the old pattern"

def build():
    T_ = {k: set(_tab(v)) for k, v in ATOMS.items()}
    L = [set(_tab(re.escape(chr(b)))) if 32 <= b < 127 else set() for b in range(128)]
    lit = lambda ch: L[ord(ch)]
    dis = lambda a, b: not (a & b)
    # facts the hand-written matchers rely on (see src/lib.rs)
    assert T_["d"] <= T_["w"], "\\d inside \\w"
    assert T_["az"] <= T_["w"] and lit("v") <= T_["w"] and lit("1") <= T_["d"] and lit("2") <= T_["d"], "word-start fast reject"
    assert dis(lit("v"), T_["d"]) and dis(lit("v"), T_["ddot"]) and dis(T_["vs"], lit("v")) and dis(T_["vs"], T_["ddot"])
    assert dis(T_["az"], lit("-")) and dis(T_["d"], lit("-")) and dis(T_["d"], lit(":")) and dis(T_["d"], lit("."))
    assert dis(T_["s"], T_["colv"]) and dis(T_["colv"], T_["d234"]) and dis(T_["s"], T_["d234"])
    g2first = set().union(*(lit(w[0]) for w in ("network", "adjacent", "local", "physical", "low", "high", "none", "required",
                                                 "unchanged", "changed", "partial", "complete", "single", "multiple")))
    assert dis(T_["s"], T_["sepc"]) and dis(T_["s"], lit("i")) and dis(T_["sepc"], g2first) and dis(lit("i"), g2first) and dis(T_["s"], g2first) and dis(T_["sepc"], lit("i"))
    def exclusive(words):  # no two alternatives can both match at one position
        for i, a in enumerate(words):
            for b in words[i + 1:]:
                assert any(dis(lit(x), lit(y)) for x, y in zip(a, b)), (a, b)
    exclusive(["attack vector", "access vector", "attack complexity", "access complexity", "privileges required", "user interaction",
               "scope", "confidentiality", "integrity", "availability", "authentication"])
    exclusive(["network", "adjacent", "local", "physical", "low", "high", "none", "required", "unchanged", "changed", "partial",
               "complete", "single", "multiple"])
    exclusive(["cvss", "score", "severity"]); exclusive(["19", "20"])
    T_["pysp"] = {c for c in range(0x110000) if chr(c).isspace()}  # str.split() / str.isspace()
    lower = [(c, chr(c).lower()) for c in range(0x110000) if chr(c).lower() != chr(c)]  # str.lower, per char
    k = leakscan.Kernel({n: _ranges(sorted(v)) for n, v in T_.items()}, [_ranges(sorted(s)) for s in L],
                        [re2_to_rust(p) for _, p in STRONG], re2_to_rust(ANCHOR_RX), lower)
    return k

K = None
def kernel():
    global K
    if K is None:
        K = build()
    return K

def so_path():
    """the compiled extension (leakscan.__file__ is the package __init__.py maturin writes)"""
    import glob
    return sorted(glob.glob(os.path.join(os.path.dirname(leakscan.__file__), "leakscan*.so")))[0]


def fingerprint():
    h = hashlib.sha256(open(so_path(), "rb").read()).hexdigest()[:12]
    return f"{h}-ucd{unicodedata.unidata_version}"

def audit(t):
    """one kernel call per text: (leak_audit.audit_text(t), (strong bitmask, "ac:" snippets, anchor numbers))"""
    hits, exl, mt, windows, ns, sm, acs, an = kernel().audit(t)
    ex = dict(exl)
    if mt is not None:
        ex["metric_table"] = [mt]
    return (set(hits), ex, windows, ns), (sm, acs, an)



SCHEMA = pa.schema([("th", pa.string()), ("hits", pa.list_(pa.string())), ("ex", pa.string()), ("windows", pa.string()),
                    ("ns", pa.large_string()), ("smask", pa.int64()), ("acs", pa.list_(pa.string())), ("anums", pa.list_(pa.string()))])
TODO = OUT = None


def key():
    """sha256[:8] over everything that decides a cached audit row: teacher/leak_audit.py, teacher/leak_scan.py, this module and
    the leakscan kernel binary"""
    h = hashlib.sha256()
    for p in (la.__file__, ls.__file__, os.path.abspath(__file__), so_path()):
        with open(p, "rb") as f:
            h.update(f.read())
    return h.hexdigest()[:8]


def init(todo, out):
    global TODO, OUT
    worker_signals()
    TODO, OUT = todo, out


def work(rg):
    r0 = time.time()
    t = pq.ParquetFile(TODO).read_row_group(rg)
    r1 = time.time(); nch = 0
    rows = {k: [] for k in SCHEMA.names}
    for h, x in zip(t.column("th").to_pylist(), t.column("text").to_pylist()):
        nch += len(x)
        (hits, ex, windows, ns), (mk, acs, an) = audit(x)
        rows["th"].append(h); rows["hits"].append(sorted(hits)); rows["ex"].append(json.dumps(ex, ensure_ascii=False))
        rows["windows"].append(json.dumps(windows, ensure_ascii=False)); rows["ns"].append(ns)
        rows["smask"].append(mk); rows["acs"].append(acs); rows["anums"].append(an)
    r2 = time.time()
    write_parquet(pa.table(rows, schema=SCHEMA), os.path.join(OUT, f"part-{int(time.time()*1e3)}-{rg:06d}.parquet"), compression="zstd")
    return len(rows["th"]), (rg, len(rows["th"]), nch, round(r1 - r0, 3), round(r2 - r1, 3), round(time.time() - r2, 3), round(time.time(), 2))


def main():
    parent_signals()
    ap = argparse.ArgumentParser()
    ap.add_argument("--view", required=True); ap.add_argument("--nvd", required=True); ap.add_argument("--cache", required=True)
    ap.add_argument("--out"); ap.add_argument("--workers", type=int, default=46)
    a = ap.parse_args(); t0 = time.time(); od = a.out or a.view; os.makedirs(od, exist_ok=True)
    PH = {}; tp = [time.time()]
    def ph(n):
        now = time.time(); PH[n] = round(now - tp[0], 2); tp[0] = now
    kernel()  # character tables built once here; forked workers inherit them
    ck = key(); out = os.path.join(a.cache, ck); os.makedirs(out, exist_ok=True)
    todo = os.path.join(a.cache, f".todo-{ck}.parquet")
    pool = get_context("fork").Pool(a.workers, initializer=init, initargs=(todo, out))  # forked while this process is small
    ph("kernel_and_pool")
    try:
        import duckdb
        con = duckdb.connect(); con.execute(f"SET threads={a.workers}; SET memory_limit='120GB'; SET preserve_insertion_order=false")
        pv, sv = os.path.join(a.view, "packets_view.parquet"), os.path.join(a.view, "sections_view.parquet")
        con.execute(f"""CREATE TEMP TABLE vt AS
                SELECT pidx, -1 AS rank, sha256(description) AS th, 'description' AS stage, NULL::VARCHAR AS url FROM read_parquet('{pv}')
                UNION ALL SELECT pidx, rank, text_sha256, stage, url FROM read_parquet('{sv}')""")
        have = os.path.join(out, "part-*.parquet")
        cached = f"(SELECT th FROM read_parquet('{have}'))" if any(f.startswith("part-") for f in os.listdir(out)) else "(SELECT NULL::VARCHAR AS th WHERE false)"
        con.execute(f"""COPY (SELECT th, any_value(text) AS text FROM (
                            SELECT text_sha256 AS th, text FROM read_parquet('{sv}')
                            UNION ALL SELECT sha256(description) AS th, description AS text FROM read_parquet('{pv}'))
                        WHERE th NOT IN {cached} GROUP BY th)
                     TO '{todo}' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 1000)""")
        pf = pq.ParquetFile(todo); n_todo, n_rg = pf.metadata.num_rows, pf.num_row_groups
        print(f"to audit: {n_todo} texts in {n_rg} groups ({time.time()-t0:.0f}s)", flush=True); ph("index_and_todo")
        done, G = 0, []
        for n, g in pool.imap_unordered(work, range(n_rg), chunksize=1):
            done += n; G.append(g)
        ph("per_text_pass")
    finally:
        pool.terminate(); pool.join()
        sweep_tmp(out)
        if os.path.exists(todo):
            os.remove(todo)
    json.dump({"columns": ["row_group", "texts", "chars", "read_s", "audit_s", "write_s", "done_unix"], "groups": G},
              open(os.path.join(od, "audit_groups.json"), "w"))
    t1 = time.time()
    nvs = {}
    with gzip.open(a.nvd, "rt") as f:
        for l in f:
            x = json.loads(l)
            p = [v["vector"] for v in x["nvd_v31"] if v.get("type") == "Primary"] or [v["vector"] for v in x["nvd_v31"]]
            if p:
                la.NV[x["cve"]] = p[0]
                if "AC:" in p[0]:
                    nvs[x["cve"]] = (p[0][p[0].index("AC:"):].lower(), "%.1f" % ls.base31(p[0]))
    con.execute(f"""CREATE TEMP TABLE hot AS SELECT c.th, c.hits, c.ex, c.windows, c.ns, c.smask, c.acs, c.anums FROM read_parquet('{have}') c
                    SEMI JOIN (SELECT DISTINCT th FROM vt) v USING (th)
                    WHERE len(c.hits) > 0 OR c.windows <> '[]' OR c.ns IS NOT NULL OR c.smask <> 0 OR len(c.acs) > 0 OR len(c.anums) > 0""")
    ph("nvd_and_hot_table")
    cache = {}
    for th, hits, ex, windows, ns, sm, acs, an in con.execute("SELECT * FROM hot").fetchall():
        cache[th] = ((set(hits), {k: [tuple(e) if isinstance(e, list) else e for e in v] for k, v in json.loads(ex).items()},
                      [tuple(w) for w in json.loads(windows)], ns), sm, acs, an)
    rows_of = collections.defaultdict(list)  # pidx -> [(th, stage, url)] of its texts that have something, description first, then rank
    for pidx, th, stage, url in con.execute("SELECT pidx, th, stage, url FROM vt SEMI JOIN hot USING (th) ORDER BY pidx, rank").fetchall():
        rows_of[pidx].append((th, stage, url))
    n_rows = con.execute("SELECT count(*) FROM vt").fetchone()[0]
    split_cves = {sp: set(v) for sp, v in con.execute(f"SELECT split, list(DISTINCT cve) FROM read_parquet('{pv}') GROUP BY split").fetchall()}
    cves_all = set().union(*split_cves.values()) if split_cves else set()
    n_cached = con.execute(f"SELECT count(*) FROM read_parquet('{have}') SEMI JOIN (SELECT DISTINCT th FROM vt) v USING (th)").fetchone()[0]
    ph("hot_parse_rows_counts")
    B = BIT; bit = lambda m, n: (m >> B[n]) & 1 == 1
    W8 = [B["w_" + k] for k in ls.WORDS]
    c = collections.Counter(); by = collections.defaultdict(collections.Counter); ex = collections.defaultdict(list)
    S = {k: {"sections": 0, "cves": set(), "split": collections.defaultdict(set), "stage": collections.Counter(), "rows": []} for k in CLASS_ORDER}
    cand = []
    def hit(k, cve, split, stage, url, th):
        s = S[k]; s["sections"] += 1; s["cves"].add(cve); s["split"][split].add(cve); s["stage"][stage] += 1
        if len(s["rows"]) < 40:
            s["rows"].append((cve, split, stage, url, th))
    for pidx, cve, split in con.execute(f"SELECT pidx, cve, split FROM read_parquet('{pv}') ORDER BY pidx").fetchall():
        rows = rows_of.get(pidx)
        if not rows:  # every text of this packet is empty for both audits
            c["packets"] += 1; c["packets_nvd_labeled"] += cve in la.NV; by[split]["packets"] += 1
            continue
        sp, lab, hits, e = la.combine(cve, split, [cache[r[0]][0] for r in rows])
        c["packets"] += 1; c["packets_nvd_labeled"] += lab; by[sp]["packets"] += 1
        for h in hits:
            c[h] += 1; by[sp][h] += 1
        for k, v in e.items():
            if len(ex[k]) < 200:
                ex[k].extend(v)
        nv = nvs.get(cve)
        for th, stage, url in rows:
            _, m, acs, an = cache[th]
            if m:
                for k in ls.STRONG_CLASSES:
                    if bit(m, "c_" + k):
                        hit(k, cve, split, stage, url, th)
                has_av = bit(m, "has_av_lit") or bit(m, "has_av_rx")
                if bit(m, "c_vector_core") and not has_av:
                    hit("vector_no_av", cve, split, stage, url, th)
                if sum((m >> b) & 1 for b in W8) >= 3:
                    hit("metric_words_3", cve, split, stage, url, th)
                if bit(m, "vector_lowercase"):
                    hit("vector_lowercase", cve, split, stage, url, th)
            if nv:
                if acs and any(s_.startswith(nv[0]) for s_ in acs):
                    hit("nvd_vector", cve, split, stage, url, th)
                if an and any(s_.startswith(nv[1]) for s_ in an):
                    cand.append((cve, split, stage, url, th, nv[1]))
    ph("packet_loop")
    def texts_for(ths):
        """text of each wanted hash: section texts by text_sha256, descriptions by sha256(description)"""
        if not ths:
            return {}
        con.execute("CREATE OR REPLACE TEMP TABLE want (th VARCHAR)"); con.executemany("INSERT INTO want VALUES (?)", [(x,) for x in sorted(ths)])
        out_ = dict(con.execute(f"SELECT text_sha256, any_value(text) FROM read_parquet('{sv}') WHERE text_sha256 IN (SELECT th FROM want) GROUP BY 1").fetchall())
        out_.update(con.execute(f"""SELECT th, any_value(description) FROM (SELECT sha256(description) AS th, description FROM read_parquet('{pv}'))
                                   WHERE th IN (SELECT th FROM want) GROUP BY 1""").fetchall())
        return out_
    if cand:  # leak_scan_r1's own check on the candidate texts
        txt = texts_for({r[4] for r in cand})
        for cve, split, stage, url, th, sc in cand:
            for m_ in ls.score_hits(txt[th]):
                g = m_.group(3)
                if g in (sc, sc.rstrip("0").rstrip(".")) or ("%.1f" % float(g) == sc and "." in g):
                    hit("nvd_score", cve, split, stage, url, th); break
    ph("nvd_score_candidates")
    t2 = time.time()
    rep = {"counts": dict(c), "by_split": {k: dict(v) for k, v in by.items()}, "samples": {k: v[:200] for k, v in ex.items()},
           "audited_now": done, "cache_texts": n_cached, "texts_combined": len(cache), "packets_combined": len(rows_of),
           "audit_s": round(t1 - t0, 1), "combine_s": round(t2 - t1, 1),
           "leak_audit_sha256_8": sha8(la.__file__),
           "script_sha256_8": sha8(os.path.abspath(__file__)), "cache_key": ck, "kernel": fingerprint()}
    strong = {"view": a.view, "nvd": a.nvd, "strong_only": True, "sections_scanned": n_rows, "packets_scanned": len(cves_all),
              "nvd_v31_cves": len(la.NV), "packets_by_split": {k: len(v) for k, v in sorted(split_cves.items())}, "classes": {},
              "built_by": "teacher/store/audit_layer.py (samples: first 40 rows per class in packet order)"}
    for k in CLASS_ORDER:
        s = S[k]
        strong["classes"][k] = {"sections": s["sections"], "packets": len(s["cves"]),
                                "packets_by_split": {sp: len(v) for sp, v in sorted(s["split"].items())},
                                "sections_by_stage_top8": dict(s["stage"].most_common(8))}
    st = texts_for({r[4] for k in CLASS_ORDER for r in S[k]["rows"]})
    with open(os.path.join(od, "samples_strong.jsonl"), "w") as fo:
        for k in CLASS_ORDER:
            rows = S[k]["rows"]
            if not rows:
                continue
            con.execute("CREATE OR REPLACE TEMP TABLE smp (i INTEGER, text VARCHAR)")
            con.executemany("INSERT INTO smp VALUES (?, ?)", [(i, st[r[4]]) for i, r in enumerate(rows)])
            pat = ls.sample_pattern(k).replace("'", "''")
            exc = dict(con.execute(f"SELECT i, regexp_extract(text, '(?i).{{0,80}}(?:{pat}).{{0,60}}') FROM smp").fetchall())
            for i, (cve, sp, stg, url, th) in enumerate(rows):
                fo.write(json.dumps({"class": k, "cve": cve, "split": sp, "stage": stg, "url": url, "excerpt": exc[i]}, ensure_ascii=False) + "\n")
    ph("reports_and_samples")
    rep["phase_s"] = PH; strong["phase_s"] = PH
    json.dump(rep, open(os.path.join(od, "leak_audit.json"), "w"), indent=1)
    strong["seconds"] = round(time.time() - t0, 1)
    json.dump(strong, open(os.path.join(od, "leak_scan_strong.json"), "w"), indent=1)
    print(json.dumps({"counts": rep["counts"], "strong": {k: (v["sections"], v["packets"]) for k, v in strong["classes"].items()},
                      "audited_now": done, "total_s": strong["seconds"], "phase_s": PH}))


if __name__ == "__main__":
    main()
