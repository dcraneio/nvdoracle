"""Inventory map for the 2026-10-24/25 performance work (2026-10-25).

Joins the sweep listing (every file changed in the work window, per host) with structure.py traces of the
production entry points, and says for each file: which piece's chain reaches it, which repo file it would replace, or that no
chain reaches it (a retire candidate). Files the chains reach that the sweep did not list (changed before the window) are
listed too, so nothing a chain depends on is missed.

Usage: python inventory_map.py --sweep SWEEP.tsv --trace T.json [--trace ...] --repo REPO --piece NAME=ENTRY_BASENAME [...]
                               --out MAP.tsv
SWEEP.tsv rows: host, modified, bytes, path (tab-separated). A piece is the closure of the named script within a trace."""
import argparse, collections, json, os, re

VERSIONED = re.compile(r"(?:_r\d+[a-z]*|_rev\d+[a-z]*|rev\d+[a-z]*|_v\d+[a-z]*)(?=\.(?:py|sh)$)")
CODE = (".py", ".sh")
CRATE = (".rs", ".toml")
SKIP_REPO = {"results", "artifacts", "data", "references", ".git", "__pycache__", "configs"}


def closures(trace, pieces):
    adj = collections.defaultdict(set)
    for e in trace["edges"]:
        adj[e["from"]].add(e["to"])
    by_base = {}
    for k, n in trace["nodes"].items():
        if n.get("path"):
            by_base.setdefault(os.path.basename(n["path"]), []).append(k)
    out = {}
    for name, base in pieces.items():
        seen, todo = set(), list(by_base.get(base, []))
        while todo:
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            todo.extend(adj[k])
        if seen:
            out[name] = seen
    return out


def repo_index(repo):
    idx = collections.defaultdict(list)
    for d, dirs, files in os.walk(repo):
        dirs[:] = [x for x in dirs if x not in SKIP_REPO]
        for f in files:
            if f.endswith(CODE):
                idx[f].append(os.path.relpath(os.path.join(d, f), repo))
    return idx


def crate_name(folder):
    for fn in ("pyproject.toml", "Cargo.toml"):
        p = os.path.join(folder, fn)
        if os.path.isfile(p):
            m = re.search(r'^\s*name\s*=\s*"([^"]+)"', open(p).read(), re.M)
            if m:
                return m.group(1)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sweep", required=True); ap.add_argument("--trace", action="append", required=True)
    ap.add_argument("--repo", required=True); ap.add_argument("--piece", action="append", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--crate", action="append", default=[], help="CRATE_FOLDER_PATH=MODULE (the crate's Python module name)")
    ap.add_argument("--work", action="append", default=[], help="HOST:FOLDER of this work; other sweep rows are kept as other-work")
    a = ap.parse_args()
    crates = dict(c.split("=", 1) for c in a.crate)
    work = tuple(w.rstrip("/") + "/" for w in a.work)
    pieces = dict(p.split("=", 1) for p in a.piece)
    idx = repo_index(a.repo)
    reach, compiled = {}, collections.defaultdict(set)   # (host, path) -> {piece}; host -> {compiled module names by piece}
    nodes = {}
    for t in (json.load(open(p)) for p in a.trace):
        cl = closures(t, pieces)
        for piece, keys in cl.items():
            for k in keys:
                n = t["nodes"][k]
                if n["kind"] in ("python", "shell"):
                    reach.setdefault((t["host"], n["path"]), set()).add(piece)
                    nodes[(t["host"], n["path"])] = n
                elif n["kind"] == "compiled":
                    compiled[(t["host"], n["name"])].add(piece)
    rows, listed = [], set()
    for line in open(a.sweep):
        f = line.rstrip("\n").split("\t")
        if len(f) != 4:
            continue
        host, ts, size, path = f
        listed.add((host, path))
        if work and not (host + ":" + path).startswith(work) and (host, path) not in reach:
            rows.append((host, ts, "", "other-work", "", path))
            continue
        name = os.path.basename(path)
        pcs = reach.get((host, path))
        if pcs:
            status = "production"
        elif name.endswith(CRATE):
            # crate source: production when the crate's module is loaded by a chain on this host
            d = next((c for c in crates if path.startswith(c + "/")), None)
            if d is None:
                d = os.path.dirname(path)
                while d != "/" and not os.path.isfile(os.path.join(d, "Cargo.toml")):
                    d = os.path.dirname(d)
            cn = crates.get(d) or (crate_name(d) if os.path.isdir(d) else None)
            pcs = compiled.get((host, cn)) or set()
            status = "crate:" + str(cn) if pcs else "crate-unused:" + str(cn)
        elif name.endswith(CODE):
            status = "not-reached"
        else:
            status = "record"
        base = VERSIONED.sub("", name)
        repl = ";".join(idx.get(base, [])) if name.endswith(CODE) else ""
        rows.append((host, ts, ",".join(sorted(pcs or [])), status, repl, path))
    for (host, path), pcs in sorted(reach.items()):
        if (host, path) not in listed:
            base = VERSIONED.sub("", os.path.basename(path))
            rows.append((host, "before-window", ",".join(sorted(pcs)), "production-older", ";".join(idx.get(base, [])), path))
    with open(a.out, "w") as f:
        f.write("host\tmodified\tpieces\tstatus\trepo_counterpart\tpath\n")
        for r in rows:
            f.write("\t".join(r) + "\n")
    cnt = collections.Counter((r[0], r[3].split(":")[0]) for r in rows)
    for (h, s), n in sorted(cnt.items()):
        print(f"{h:8} {s:18} {n:>5}")
    print("rows", len(rows), "->", a.out)


if __name__ == "__main__":
    main()
