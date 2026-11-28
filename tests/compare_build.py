"""Output and timing comparison between two runs of a production chain (2026-10-25).

compare: every item in a check list (tests/compare/<chain>.json) is compared between a reference run folder and a candidate
run folder; every file of the reference that no item covers and no ignore pattern names is reported as UNCHECKED, so nothing
passes by being left out.
  table   a Parquet file or a folder of Parquet parts, read as one table: column names and types, row count, an order-free
          content hash (sum of row hashes) and an ordered hash (row hash with row number). "order": "ignore" accepts the same
          rows in another order (part files written by a pool); anything else must match in order too.
  lines   a .jsonl / .jsonl.gz / .jsonl.zst / text file: sha256 of the decompressed bytes; on a mismatch, the line count and an
          order-free line hash say whether only the order differs ("order": "ignore" accepts that, for files whose line order a
          worker pool decides).
  json    parsed and compared leaf by leaf. Keys matching the check list's "json_ignore" or the item's "ignore" patterns
          (recorded run times; identities of code that is meant to change) are dropped and listed in the result. Run folder
          names in string values are rewritten by --map (reference folder -> candidate folder) before comparing, so paths
          must still point at the same place within the run. The result gives the number of compared leaves.
  arrays  .npz / .npy: array names, dtypes, shapes and sha256 of the bytes, array by array (an object array: of its JSON text).
  pickle  sha256 of the bytes; on a mismatch both are loaded and compared structurally (numpy arrays by dtype, shape, bytes),
          after dropping dict entries whose key path matches the item's "ignore" patterns (a run time stored in the object).
  bytes   sha256 of the bytes.
Item paths are relative glob patterns (hash-named cache folders: store/mask/*); each must match exactly one path per run.

timing: per-stage wall (and CPU where the run records it) from both runs' timing files, candidate against reference. A stage is
SLOWER when candidate > reference + max(--abs-tol, --rel-tol x reference); defaults 3 s and 5% (Default, set from the
spread between the two full teacher runs of 2026-10-25: largest same-code stage difference 2.12 s on 27.52 s).

Usage:
  python compare_build.py compare --checks CHECKS.json --ref DIR --cand DIR --out RESULT.json [--threads N]
  python compare_build.py timing --ref FILE [--ref FILE ...] --cand FILE [--cand FILE ...] --out RESULT.json
Exit status 0 only when every item matches (compare) or no stage is slower (timing)."""
import argparse, fnmatch, glob, gzip, hashlib, io, json, os, pickle, re, sys

CHUNK = 1 << 22


def sha_stream(f):
    h = hashlib.sha256()
    for b in iter(lambda: f.read(CHUNK), b""):
        h.update(b)
    return h.hexdigest()


def open_text(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rb")
    if path.endswith(".zst"):
        import zstandard
        return zstandard.ZstdDecompressor().stream_reader(open(path, "rb"))
    return open(path, "rb")


def one(root, pattern):
    hits = sorted(glob.glob(os.path.join(root, pattern)))
    return hits[0] if len(hits) == 1 else None, len(hits)


# ---------------------------------------------------------------- handlers: each returns a comparable summary dict

def sum_table(path, threads):
    import duckdb
    files = sorted(glob.glob(os.path.join(path, "*.parquet"))) if os.path.isdir(path) else [path]
    if not files:
        return {"error": "no parquet files"}
    con = duckdb.connect(config={"threads": threads, "preserve_insertion_order": True})
    src = "read_parquet(" + repr(files) + ", union_by_name=true)"
    cols = con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()
    n, unordered, ordered = con.execute(
        f"SELECT count(*), sum(hash(t)::HUGEINT)::VARCHAR, sum(hash(t, rn)::HUGEINT)::VARCHAR "
        f"FROM (SELECT t, row_number() OVER () AS rn FROM {src} t)").fetchone()
    con.close()
    return {"columns": sorted((c[0], c[1]) for c in cols), "rows": n, "content": unordered, "ordered": ordered,
            "parts": len(files)}


def sum_lines(path):
    with open_text(path) as f:
        return {"sha256": sha_stream(f)}


def lines_detail(path):
    n, acc = 0, 0
    with open_text(path) as f:
        for line in (io.BufferedReader(f) if path.endswith(".zst") else f):
            n += 1
            acc = (acc + int.from_bytes(hashlib.blake2b(line.rstrip(b"\n"), digest_size=16).digest(), "big")) % (1 << 128)
    return {"lines": n, "line_multiset": format(acc, "032x")}


def flatten(x, prefix=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from flatten(v, f"{prefix}/{k}")
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, x


def sum_json(path, ignore, mapping=()):
    """leaves of a JSON file; keys matching `ignore` dropped (and listed); string values with a run folder rewritten by
    `mapping` (reference run folder -> candidate run folder), so a path still has to point at the same place in its run"""
    pats = [re.compile(p) for p in ignore]
    leaves, dropped = {}, set()
    for k, v in flatten(json.load(open(path))):
        if any(p.search(k) for p in pats):
            dropped.add(re.sub(r"\[\d+\]", "[]", k))
        else:
            if isinstance(v, str):
                for a, b in mapping:
                    v = v.replace(a, b)
            leaves[k] = v
    return {"leaves": leaves, "ignored": sorted(dropped)}


def array_digest(a):
    """dtype, shape and sha256 of the bytes; an object array (strings saved with dtype=object) by its JSON text"""
    import numpy as np
    raw = json.dumps(a.tolist()).encode() if a.dtype == object else np.ascontiguousarray(a).tobytes()
    return [str(a.dtype), list(a.shape), hashlib.sha256(raw).hexdigest()]


def sum_arrays(path):
    import numpy as np
    out = {}
    if path.endswith(".npz"):
        with np.load(path, allow_pickle=True) as z:  # object arrays need it; these are the runs' own outputs
            for k in sorted(z.files):
                out[k] = array_digest(z[k])
    else:
        out[""] = array_digest(np.load(path, allow_pickle=True))
    return {"arrays": out}


def drop_keys(x, pats, prefix=""):
    """the object with dict entries whose key path matches a pattern removed (run-specific fields stored inside a pickle)"""
    if not pats or not isinstance(x, dict):
        return x
    return {k: drop_keys(v, pats, f"{prefix}/{k}") for k, v in x.items() if not any(p.search(f"{prefix}/{k}") for p in pats)}


def deep_equal(a, b):
    import numpy as np
    if isinstance(a, np.ndarray) or isinstance(b, np.ndarray):
        return isinstance(a, np.ndarray) and isinstance(b, np.ndarray) and a.dtype == b.dtype and a.shape == b.shape \
            and np.ascontiguousarray(a).tobytes() == np.ascontiguousarray(b).tobytes()
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(deep_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(deep_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, float) and a != a:
        return b != b
    if hasattr(a, "__dict__") and not isinstance(a, type):  # a fitted object (e.g. a scikit-learn vectorizer): compare its state
        return deep_equal(vars(a), vars(b))
    return a == b


def same_leaf(a, b):
    """JSON leaf equality; NaN equals NaN (a statistic over an empty population is NaN in both runs)"""
    if isinstance(a, float) and isinstance(b, float) and a != a and b != b:
        return True
    return a == b


def compare_item(item, rp, cp, threads):
    kind = item["kind"]
    if kind == "table":
        r, c = sum_table(rp, threads), sum_table(cp, threads)
        keys = ["columns", "rows", "content"] + ([] if item.get("order") == "ignore" else ["ordered"])
        diff = [k for k in keys if r.get(k) != c.get(k)]
        return not diff, {"ref": r, "cand": c, "differs": diff}
    if kind == "lines":
        r, c = sum_lines(rp), sum_lines(cp)
        if r == c:
            return True, {"sha256": r["sha256"]}
        rd, cd = lines_detail(rp), lines_detail(cp)
        same_lines = rd == cd
        return same_lines and item.get("order") == "ignore", {"ref": dict(r, **rd), "cand": dict(c, **cd),
                                                               "only_order_differs": same_lines}
    if kind == "json":
        ign = item.get("ignore", []) + JSON_IGNORE
        r, c = sum_json(rp, ign, MAPPING), sum_json(cp, ign)
        keys = sorted(set(r["leaves"]) | set(c["leaves"]))
        diff = [k for k in keys if not same_leaf(r["leaves"].get(k, "<missing>"), c["leaves"].get(k, "<missing>"))]
        return not diff, {"compared_leaves": len(keys), "ignored_keys": sorted(set(r["ignored"]) | set(c["ignored"])),
                          "differs": [{"key": k, "ref": r["leaves"].get(k, "<missing>"), "cand": c["leaves"].get(k, "<missing>")}
                                      for k in diff[:50]], "n_differs": len(diff)}
    if kind == "arrays":
        r, c = sum_arrays(rp), sum_arrays(cp)
        names = sorted(set(r["arrays"]) | set(c["arrays"]))
        diff = [k for k in names if r["arrays"].get(k) != c["arrays"].get(k)]
        return not diff, {"arrays": len(names), "differs": diff}
    if kind == "pickle":
        rs, cs = sha_stream(open(rp, "rb")), sha_stream(open(cp, "rb"))
        if rs == cs:
            return True, {"sha256": rs, "how": "bytes"}
        pats = [re.compile(p) for p in item.get("ignore", [])]
        eq = deep_equal(drop_keys(pickle.load(open(rp, "rb")), pats), drop_keys(pickle.load(open(cp, "rb")), pats))
        return eq, {"how": "loaded", "ignored": item.get("ignore", []), "ref_sha256": rs, "cand_sha256": cs}
    if kind == "bytes":
        rs, cs = sha_stream(open(rp, "rb")), sha_stream(open(cp, "rb"))
        return rs == cs, {"ref": rs, "cand": cs}
    raise ValueError("unknown kind " + kind)


def files_under(root, path):
    if os.path.isdir(path):
        return {os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(path) for f in fs}
    return {os.path.relpath(path, root)}


JSON_IGNORE, MAPPING = [], []


def cmd_compare(a):
    checks = json.load(open(a.checks))
    JSON_IGNORE[:] = checks.get("json_ignore", [])
    MAPPING[:] = [tuple(m.split("=", 1)) for m in a.map]
    ignore = checks.get("ignore_files", [])
    results, covered_r, covered_c, ok = [], set(), set(), True
    for item in checks["items"]:
        if item["name"] in a.skip:
            results.append({"name": item["name"], "path": item["path"], "kind": item["kind"], "match": None, "skipped": True})
            for root, cov in ((a.ref, covered_r), (a.cand, covered_c)):
                for p in glob.glob(os.path.join(root, item["path"])):
                    cov |= files_under(root, p)
            print("SKIP   " + item["name"], flush=True)
            continue
        rp, nr = one(a.ref, item["path"])
        cp, nc = one(a.cand, item.get("cand_path", item["path"]))
        rec = {"name": item["name"], "path": item["path"], "kind": item["kind"]}
        if rp is None or cp is None:
            rec.update(match=False, error=f"path matched {nr} in reference and {nc} in candidate (need exactly 1 each)")
        else:
            covered_r |= files_under(a.ref, rp); covered_c |= files_under(a.cand, cp)
            try:
                m, detail = compare_item(item, rp, cp, a.threads)
                rec.update(match=m, **detail)
            except Exception as e:  # a handler failure is a failed item, not a pass
                rec.update(match=False, error=f"{type(e).__name__}: {e}")
        ok &= bool(rec["match"])
        results.append(rec)
        print(("MATCH  " if rec["match"] else "DIFFER ") + item["name"] + ("" if rec["match"] else "  " + json.dumps(
            rec.get("error") or rec.get("differs") or rec.get("n_differs") or "", default=str)[:200]), flush=True)
    allr = files_under(a.ref, a.ref); allc = files_under(a.cand, a.cand)
    skip = lambda p: any(fnmatch.fnmatch(p, g) or fnmatch.fnmatch(os.path.basename(p), g) for g in ignore)
    unchecked = sorted(p for p in allr - covered_r if not skip(p))
    cand_only = sorted(p for p in allc - covered_c if not skip(p) and p not in allr)
    ok &= not unchecked
    out = {"checks": a.checks, "ref": a.ref, "cand": a.cand, "pass": ok, "skipped": a.skip, "map": a.map,
           "json_ignore": JSON_IGNORE, "items": results, "unchecked_ref_files": unchecked,
           "candidate_only_files": cand_only, "tool_sha8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8]}
    json.dump(out, open(a.out, "w"), indent=1, default=str)
    print(f"{'PASS' if ok else 'FAIL'}: {sum(bool(r['match']) for r in results)}/{len(results)} items match "
          f"({sum(1 for r in results if r.get('skipped'))} skipped by --skip); "
          f"{len(unchecked)} reference files unchecked; {len(cand_only)} candidate-only files -> {a.out}")
    sys.exit(0 if ok else 1)


# ---------------------------------------------------------------- timing

STAGE = re.compile(r"<<\s+(?P<name>[A-Za-z0-9_]+)(?:\s*\([^)]*\))?\s+(?:(?P<sec>[\d.]+) s\b|wall_(?P<wall>[\d.]+)_s"
                   r"(?: cpu_(?P<u>[\d.]+)\+(?P<s>[\d.]+)_s)?)")
TIMEF = re.compile(r"^(?P<name>[A-Za-z0-9_]+) wall_(?P<wall>[\d.]+)_s cpu_(?P<u>[\d.]+)\+(?P<s>[\d.]+)_s")


def read_timings(files):
    st = {}
    for p in files:
        for line in open(p, errors="replace"):
            m = STAGE.search(line) or TIMEF.search(line)
            if not m:
                continue
            g = m.groupdict()
            wall = float(g.get("wall") or g.get("sec"))
            cpu = float(g["u"]) + float(g["s"]) if g.get("u") else None
            st[g["name"]] = {"wall": wall, "cpu": cpu}
    return st


def cmd_timing(a):
    r, c = read_timings(a.ref), read_timings(a.cand)
    rows, ok = [], True
    for name in list(r) + [n for n in c if n not in r]:
        rec = {"stage": name, "ref": r.get(name), "cand": c.get(name)}
        if name not in r or name not in c:
            rec["verdict"] = "only in " + ("candidate" if name in c else "reference")
        else:
            verdicts = []
            for k in ("wall", "cpu"):
                rv, cv = r[name][k], c[name][k]
                if rv is None or cv is None:
                    continue
                tol = max(a.abs_tol, a.rel_tol * rv)
                verdicts.append(f"{k} SLOWER" if cv > rv + tol else f"{k} ok")
            rec["verdict"] = ", ".join(verdicts)
            ok &= "SLOWER" not in rec["verdict"]
        rows.append(rec)
        f = lambda x, k: "-" if not x or x.get(k) is None else f"{x[k]:.2f}"
        print(f"{name:14} wall {f(r.get(name), 'wall'):>9} -> {f(c.get(name), 'wall'):>9}   "
              f"cpu {f(r.get(name), 'cpu'):>10} -> {f(c.get(name), 'cpu'):>10}   {rec['verdict']}")
    json.dump({"pass": ok, "abs_tol": a.abs_tol, "rel_tol": a.rel_tol, "stages": rows, "ref": a.ref, "cand": a.cand},
              open(a.out, "w"), indent=1)
    print("PASS" if ok else "FAIL", "->", a.out)
    sys.exit(0 if ok else 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("compare"); c.add_argument("--checks", required=True); c.add_argument("--ref", required=True)
    c.add_argument("--cand", required=True); c.add_argument("--out", required=True)
    c.add_argument("--threads", type=int, default=os.cpu_count())
    c.add_argument("--skip", action="append", default=[], help="item name to leave out (recorded in the result)")
    c.add_argument("--map", action="append", default=[], help="REF_TEXT=CAND_TEXT rewritten in reference JSON strings "
                   "(run folder names), recorded in the result")
    t = sp.add_parser("timing"); t.add_argument("--ref", action="append", required=True)
    t.add_argument("--cand", action="append", required=True); t.add_argument("--out", required=True)
    t.add_argument("--abs-tol", type=float, default=3.0); t.add_argument("--rel-tol", type=float, default=0.05)
    a = ap.parse_args()
    {"compare": cmd_compare, "timing": cmd_timing}[a.cmd](a)


if __name__ == "__main__":
    main()
