"""CVE id lists for the closeout rebuild's backlog and legacy tier inventories (2026-10-25; before, an inline script in
the rebuild chain). Writes OUT/backlog-ids.jsonl.gz and OUT/legacy-ids.jsonl.gz ({"id": CVE} per line, sorted) and
OUT/backlog-split.json / OUT/legacy-split.json (empty splits: every CVE of the group counts as "other").
  backlog  every CVE of the closeout backlog references (BACKLOG_REFS: {cves: [...]} per line)
  legacy   unlabeled CVEs with NVD metrics in the legacy count scope (SCOPE: {cve, group, nvd_metrics} per line)
Usage: python harness/refs/closeout_group_ids.py BACKLOG_REFS SCOPE OUT_DIR"""
import gzip, json, sys


def main():
    src, scope, w = sys.argv[1:4]
    backlog, legacy = set(), set()
    with gzip.open(src, "rt") as f:
        for l in f:
            backlog.update(json.loads(l)["cves"])
    with gzip.open(scope, "rt") as f:
        for l in f:
            r = json.loads(l)
            if r["group"] == "unlabeled" and r.get("nvd_metrics"):
                legacy.add(r["cve"])
    for name, ids in (("backlog", backlog), ("legacy", legacy)):
        with gzip.open(f"{w}/{name}-ids.jsonl.gz", "wt") as f:
            for c in sorted(ids):
                f.write(json.dumps({"id": c}) + "\n")
        with open(f"{w}/{name}-split.json", "w") as f:
            json.dump({"ids": {"train": [], "val": [], "test": [], "ctivsp": []}, "note": f"{name} CVEs: no split (all counted as other)"}, f)
    print(len(backlog), "backlog CVEs;", len(legacy), "legacy CVEs")


if __name__ == "__main__":
    main()
