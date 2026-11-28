"""Split an encoder predictions file into chunks of at most N CVEs, by sorted id, for scoring in memory-bounded parts
(2026-10-26). Scoring is per CVE (training pools, histories and lines are fixed), checked by scoring the 2026 set whole and in two parts.
Usage: python3 split_preds.py PREDS_JSONL_GZ N OUT_PREFIX [ID_FILTER_LABELS]  -> OUT_PREFIX_<k>.jsonl.gz (only ids in the labels file if given)"""
import gzip, json, sys
P, N, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
keep = {json.loads(l)["id"] for l in gzip.open(sys.argv[4], "rt")} if len(sys.argv) > 4 else None
rows = sorted((json.loads(l)["id"], l) for l in gzip.open(P, "rt"))
rows = [x for x in rows if keep is None or x[0] in keep]
for k in range(0, len(rows), N):
    with gzip.open("%s_%d.jsonl.gz" % (OUT, k // N), "wt") as f:
        for _, l in rows[k:k + N]:
            f.write(l)
print(json.dumps({"cves": len(rows), "chunks": (len(rows) + N - 1) // N}))
