"""Stage cache for the gold reranker chain and scoring path (2026-10-18; caches every stage).

Runs CMD unless an identical earlier run is stored, in which case its outputs are restored instead.
Key (sha256 of a JSON record): stage name; CMD with the watched output folder replaced by <OUT>; content of every .py file in CMD; content
of every module under the --code folders that the stage's own .py files import, directly or through each other (the import closure,
found by parsing import statements; so an edit to a module a stage does not import
no longer invalidates that stage; an import into the package that cannot be resolved keys the stage on every module under --code,
as before); content of every other CMD argument that is
an existing file (except the --out paths: files the stage itself writes, which are outputs, not inputs) and of every --in path (a
file, or every file under a folder); the RR_* settings (except cache locations) and
OMP_NUM_THREADS; the Python, numpy, scipy, scikit-learn and LightGBM versions.
Outputs: files created or changed under --watch while CMD ran (minus --exclude names), stored with a manifest (key record, output sizes
and hashes, thread settings, seconds, time). A failed or interrupted CMD stores nothing (Ctrl+C stops CMD).
File hashes are memoized by (real path, size, mtime) in the cache folder. Cache folder: RR_STAGE_CACHE (default
$NVDORACLE_DATA/cache/stages).
Usage: python analysis/reranker/gold/stage_cache.py --name NAME --watch DIR [--code DIR ...] [--in PATH ...] [--out PATH ...] [--exclude RELPATH ...] -- CMD ..."""
import argparse, ast, datetime, hashlib, importlib.metadata, json, os, platform, shutil, signal, subprocess, sys, time

from analysis.paths import DATA  # NVDORACLE_DATA, else <repo>/data

ROOT = os.environ.get("RR_STAGE_CACHE") or os.path.join(DATA, "cache", "stages")
PACKAGES = {"numpy": "numpy", "scipy": "scipy", "sklearn": "scikit-learn", "lightgbm": "lightgbm"}  # key name -> distribution


def fhash(p, memo):
    st = os.stat(p); k = f"{os.path.realpath(p)}|{st.st_size}|{st.st_mtime_ns}"
    if k not in memo:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for b in iter(lambda: f.read(1 << 22), b""):
                h.update(b)
        memo[k] = h.hexdigest()
    return memo[k]


def files_under(d):
    return sorted(os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs)


def snapshot(d):
    return {os.path.relpath(p, d): (os.stat(p).st_size, os.stat(p).st_mtime_ns) for p in files_under(d)} if os.path.isdir(d) else {}


def package_modules(code_dirs):
    """dotted module name -> file, for every .py under each --code folder, named from the PYTHONPATH entry that contains the folder"""
    roots = [os.path.realpath(r) for r in os.environ.get("PYTHONPATH", "").split(os.pathsep) if r]
    mods = {}
    for d in code_dirs:
        d = os.path.realpath(d); base = next((r for r in roots if d == r or d.startswith(r + os.sep)), None)
        if base is None:
            return None
        for f in files_under(d):
            if f.endswith(".py"):
                rel = os.path.relpath(f, base)[:-3].split(os.sep)
                mods[".".join(rel[:-1] if rel[-1] == "__init__" else rel)] = f
    return mods


def repo_module(name, roots):
    """a dotted name that is a module file or folder on a PYTHONPATH entry (repo code outside --code, e.g. analysis.reranker.X, or a
    name imported from such a module): it is not part of the --code key, as before"""
    parts = name.split(".")
    for r in roots:
        full = os.path.join(r, *parts)
        if os.path.isfile(full + ".py") or os.path.isdir(full) or (len(parts) > 1 and os.path.isfile(os.path.join(r, *parts[:-1]) + ".py")):
            return True
    return False


def import_closure(scripts, code_dirs):
    """files under code_dirs that the scripts import, directly or through each other; None when an import into the package cannot be
    resolved statically (relative imports, or a package name that matches no module file), so the caller keys on every module"""
    mods = package_modules(code_dirs)
    if mods is None:
        return None
    roots = [os.path.realpath(r) for r in os.environ.get("PYTHONPATH", "").split(os.pathsep) if r]
    prefixes = {m.split(".")[0] for m in mods}; seen, todo = set(), [os.path.realpath(x) for x in scripts]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        with open(f, "rb") as fh:
            tree = ast.parse(fh.read(), f)
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom):
                if n.level:
                    return None
                names = [n.module] + [n.module + "." + a.name for a in n.names]
            elif isinstance(n, ast.Import):
                names = [a.name for a in n.names]
            else:
                continue
            for name in names:
                if name.split(".")[0] not in prefixes:
                    continue
                hit = [m for m in (name, name.rsplit(".", 1)[0]) if m in mods]
                if not hit and not any(k.startswith(name + ".") for k in mods) and not repo_module(name, roots):
                    return None  # neither a package module, a package folder, nor repo code outside --code: not statically known
                todo += [mods[m] for m in hit]
    inside = {os.path.realpath(f) for f in mods.values()}
    return sorted(f for f in seen if f in inside)


def versions():
    v = {"python": platform.python_version()}
    for key, dist in PACKAGES.items():
        try:
            v[key] = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            v[key] = None
    return v


def main(argv):
    i = argv.index("--"); cmd = argv[i + 1:]
    ap = argparse.ArgumentParser(); ap.add_argument("--name", required=True); ap.add_argument("--watch", required=True)
    ap.add_argument("--code", action="append", default=[]); ap.add_argument("--in", dest="inp", action="append", default=[])
    ap.add_argument("--exclude", action="append", default=[]); ap.add_argument("--out", action="append", default=[])
    o = ap.parse_args(argv[:i]); os.makedirs(o.watch, exist_ok=True); W = os.path.realpath(o.watch)
    os.makedirs(ROOT, exist_ok=True); memo_p = os.path.join(ROOT, "filehash_memo.json")
    try:
        with open(memo_p) as f:
            memo = json.load(f)
    except (OSError, ValueError):
        memo = {}
    norm = [x.replace(W, "<OUT>").replace(o.watch.rstrip("/"), "<OUT>") for x in cmd]
    scripts = {os.path.basename(x): fhash(x, memo) for x in cmd if x.endswith(".py") and os.path.isfile(x)}
    closure = import_closure([x for x in cmd if x.endswith(".py") and os.path.isfile(x)], o.code) if o.code else []
    if closure is None:
        code = {os.path.relpath(f, d): fhash(f, memo) for d in o.code for f in files_under(d) if f.endswith(".py")}
    else:
        code = {os.path.relpath(f, d): fhash(f, memo) for d in o.code for f in closure if os.path.realpath(f).startswith(os.path.realpath(d) + os.sep)}
    declared = {os.path.realpath(p) for p in o.out}
    ins = {x.replace(W, "<OUT>"): fhash(x, memo) for x in cmd if os.path.isfile(x) and not x.endswith(".py") and os.path.realpath(x) not in declared}
    for x in o.inp:
        for f in (files_under(x) if os.path.isdir(x) else [x]):
            ins[f.replace(W, "<OUT>")] = fhash(f, memo)
    env = {k: v for k, v in sorted(os.environ.items()) if (k.startswith("RR_") and k not in ("RR_CACHE", "RR_STAGE_CACHE")) or k == "OMP_NUM_THREADS"}
    rec = {"stage": o.name, "cmd": norm, "scripts": scripts, "code": code, "code_rule": "import closure" if closure is not None else "every module", "inputs": dict(sorted(ins.items())), "env": env, "versions": versions()}
    key = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest(); entry = os.path.join(ROOT, o.name, key)
    tmpm = memo_p + f".tmp{os.getpid()}"
    with open(tmpm, "w") as f:
        json.dump(memo, f)
    os.replace(tmpm, memo_p)
    if os.path.exists(os.path.join(entry, "manifest.json")):
        with open(os.path.join(entry, "manifest.json")) as f:
            man = json.load(f)
        t = time.time()
        for rel in man["outputs"]:
            dst = os.path.join(W, rel); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copy2(os.path.join(entry, "files", rel), dst)
        print(f"stage cache HIT {o.name} {key[:16]} restored {len(man['outputs'])} files in {time.time() - t:.1f} s "
              f"(stored run took {man['seconds']} s, threads {man['threads']})", flush=True)
        return 0
    before = snapshot(W); t = time.time(); child = subprocess.Popen(cmd, start_new_session=True)
    try:
        rc = child.wait()
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except OSError:
            pass
        child.wait(); raise
    if rc != 0:
        return rc
    secs = round(time.time() - t, 1); after = snapshot(W)
    outs = sorted(r for r, s in after.items() if before.get(r) != s and r not in o.exclude)
    tmp = entry + f".tmp{os.getpid()}"; os.makedirs(os.path.join(tmp, "files"), exist_ok=True)
    for rel in outs:
        dst = os.path.join(tmp, "files", rel); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copy2(os.path.join(W, rel), dst)
    man = dict(rec, key=key, outputs={r: {"bytes": os.path.getsize(os.path.join(W, r)), "sha256": fhash(os.path.join(W, r), memo)} for r in outs},
               seconds=secs, threads={k: env.get(k) for k in ("OMP_NUM_THREADS", "RR_JOBS", "RR_PROCS", "RR_BIG", "RR_SMALL")},
               created=datetime.datetime.now().astimezone().isoformat())
    with open(os.path.join(tmp, "manifest.json"), "w") as f:
        json.dump(man, f, indent=1)
    if os.path.exists(entry):
        shutil.rmtree(tmp)
    else:
        os.replace(tmp, entry)
    print(f"stage cache STORED {o.name} {key[:16]} {len(outs)} files, ran {secs} s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
