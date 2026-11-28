"""Check a corpus release against the gold sections file: every row in exactly one place, text rows byte-equal to the sections
text, pointer hashes equal, CVE and source per row unchanged, dropped rows absent; prints one sample row per source.
Usage: python3 release/corpus/verify.py SECTIONS_GZ RELEASE_DIR LICENSE_MAP_JSON"""
import gzip, hashlib, json, sys
import pyarrow.parquet as pq
SEC, OUT, MAP = sys.argv[1:4]
lm = json.load(open(MAP)); cls = lambda s: lm["stages"].get(s, lm["default"])["class"]
T = pq.read_table(OUT + "/text.parquet", columns=["row", "cve", "source", "text", "sha256", "url", "fetched_utc", "notice"]).to_pydict()
P = pq.read_table(OUT + "/pointers.parquet", columns=["row", "cve", "source", "sha256", "url", "archive_url"]).to_pydict()
t = {r: k for k, r in enumerate(T["row"])}; p = {r: k for k, r in enumerate(P["row"])}
assert not set(t) & set(p), "row in both files"
bad = {"text_mismatch": 0, "hash_mismatch": 0, "wrong_class": 0, "absent": 0, "cve_mismatch": 0}; n = 0
with gzip.open(SEC, "rt", encoding="utf-8") as f:
    for i, l in enumerate(f):
        r = json.loads(l); n += 1; c = cls(r["stage"]); h = hashlib.sha256(r["text"].encode()).hexdigest()
        if c == "text":
            k = t.get(i)
            if k is None: bad["absent"] += 1; continue
            bad["text_mismatch"] += T["text"][k] != r["text"]; bad["hash_mismatch"] += T["sha256"][k] != h
            bad["cve_mismatch"] += T["cve"][k] != r["cve"]; bad["wrong_class"] += T["source"][k] != r["stage"]
        elif c == "pointer":
            k = p.get(i)
            if k is None: bad["absent"] += 1; continue
            bad["hash_mismatch"] += P["sha256"][k] != h; bad["cve_mismatch"] += P["cve"][k] != r["cve"]; bad["wrong_class"] += P["source"][k] != r["stage"]
        else:
            bad["absent"] += (i in t) or (i in p)
print("rows", n, "text", len(T["row"]), "pointers", len(P["row"]), bad)
if any(bad.values()):
    raise SystemExit("verification failed")
import collections, random
random.seed(1); ex = collections.defaultdict(list)
for k in range(len(T["row"])): ex[T["source"][k]].append(k)
for s, ks in sorted(ex.items()):
    k = random.choice(ks); print("TEXT", s, T["cve"][k], T["url"][k], T["fetched_utc"][k], (T["notice"][k] or "")[:80])
ex = collections.defaultdict(list)
for k in range(len(P["row"])): ex[P["source"][k]].append(k)
for s in ("web", "msrc", "closeout_web", "wayback", "ghsa_repo", "closeout_paced"):
    k = random.choice(ex[s]); print("PTR", s, P["cve"][k], P["url"][k][:90], P["archive_url"][k][:110])
