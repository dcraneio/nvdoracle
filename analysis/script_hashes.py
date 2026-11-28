"""Manifest of the script hashes recorded in results/ against the scripts published in this repository.

Every "script_sha256" field in a results JSON file (with the "script" path beside it, where the record has one) is matched to the
repository: current (the recorded hash is the published file's), comment-only (the recorded hash is the file's previous committed
version and the published one differs from it only in comments and docstrings, per COMMENT_ONLY_TSV), changed (previous committed
version, code changed since), or earlier version (not in this repository's history: the study's working copy before the repository
rewrite of 2026-10-25/27). Writes OUT_TSV and OUT_TSV.summary.json.
Usage: python3 analysis/script_hashes.py COMMENT_ONLY_TSV OUT_TSV   (repository root as the working directory)"""
import collections, glob, hashlib, json, os, subprocess, sys

def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()

def walk(o, path, out):
    if isinstance(o, dict):
        if isinstance(o.get("script_sha256"), str):
            out.append((path, o.get("script") if isinstance(o.get("script"), str) else "", o["script_sha256"]))
        for k, v in o.items():
            walk(v, f"{path}/{k}", out)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, f"{path}[{i}]", out)

def main(co_tsv, out):
    files = subprocess.run(["git", "-c", "safe.directory=*", "ls-files", "--cached", "--others", "--exclude-standard"], capture_output=True, text=True).stdout.split()
    current = {sha(f): f for f in files if f.endswith((".py", ".sh")) and os.path.exists(f)}
    prev = {}
    for l in open(co_tsv, encoding="utf-8").read().splitlines()[1:]:
        f, h_old, h_new, ok = l.split("\t")
        prev[h_old] = (f, "comment-only" if ok == "yes" else "changed")
    rows, cnt = [], collections.Counter()
    for f in sorted(x for x in files if x.startswith("results/") and x.endswith(".json")):
        try:
            d = json.load(open(f, encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        found = []; walk(d, "", found)
        for path, script, h in found:
            if h in current: rel, pub = "current", current[h]
            elif h in prev: pub, rel = prev[h]
            else: rel, pub = "earlier version", script if script and os.path.exists(script) else ""
            rows.append((f, path or "/", script, h, rel, pub)); cnt[rel] += 1
    with open(out, "w", encoding="utf-8", newline="\n") as fo:
        fo.write("record\tfield\tscript_recorded\tscript_sha256\trelation\tpublished_file\n")
        for r in rows:
            fo.write("\t".join(r) + "\n")
    json.dump({"fields": len(rows), "by_relation": dict(cnt), "script_sha256": sha(__file__)}, open(out + ".summary.json", "w", encoding="utf-8"), indent=1)
    print(len(rows), dict(cnt))

if __name__ == "__main__":
    main(*sys.argv[1:3])
