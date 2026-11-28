"""The scoring path's out-of-fold file, composed from the chain's own outputs (2026-10-18): picks and runner-ups from the pick vectors, confidence from the spec stage (kernel spec expert; level 1
elsewhere), the kernel level-1 raw/ok from the experts file, NVD vector / era / publication from the labels, candidate counts and
gold-in-candidates from the chain table.
Writes OUT_PREFIX_cves.jsonl.gz and OUT_PREFIX.json.
Usage: python analysis/reranker/gold/compose_oof.py OUT_PREFIX LABELS CHAIN_DRIFT_NPZ L1_CVES SPEC_CVES PICK_VECTORS_CVES"""
import gzip, hashlib, json, os, sys, time

import numpy as np

from analysis.reranker.gold.common import by_id, read_labels, sha256_file, vs


def main(argv):
    OUTP, LAB, CDRIFT, L1, SPEC, PV = argv; t0 = time.time()
    d = np.load(CDRIFT, allow_pickle=True); tid = [str(x) for x in d["train_ids"]]; y = d["ytrain"].astype(int); g = d["gtrain"].astype(np.int64)
    starts = np.r_[0, np.flatnonzero(np.diff(g)) + 1, len(g)]
    if not np.all(g[starts[:-1]] == np.arange(len(tid))):
        raise SystemExit(f"{CDRIFT}: rows are not grouped one block per CVE")
    gic = np.maximum.reduceat(y, starts[:-1]) > 0
    lab, era, pub = read_labels(LAB, set(tid)); l1, sp, pv = by_id(L1), by_id(SPEC), by_id(PV)
    n = ok_n = 0
    with gzip.open(OUTP + "_cves.jsonl.gz", "wt") as fo:
        for i, c in enumerate(tid):
            nvd = vs(lab[c][1]); pick = pv[c]["pick"]; ok = pick == nvd; kern = l1[c]["family"] == "kernel"; n += 1; ok_n += ok
            if not (pv[c]["family"] == l1[c]["family"] and pv[c]["fold"] == l1[c]["fold"] and sp[c]["spec_ok"] == ok):
                raise SystemExit(f"{c}: pick vectors, level-1 and spec files disagree")
            fo.write(json.dumps({"id": c, "family": l1[c]["family"], "fold": int(l1[c]["fold"]), "era": era.get(c), "published": pub.get(c, "")[:10],
                                 "pick": pick, "runner_up": pv[c]["runner_up"], "nvd": nvd, "ok": bool(ok), "raw": sp[c]["spec_raw"],
                                 "pick_source": "kernel_spec" if kern else "level1", "n_cand": int(starts[i + 1] - starts[i]),
                                 "l1_raw": l1[c]["expert_raw"] if kern else None, "l1_ok": l1[c]["expert_ok"] if kern else None,
                                 "gold_in_candidates": bool(gic[i])}) + "\n")
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    summ = {"script_sha256": own, "inputs": {p: sha256_file(p) for p in (LAB, CDRIFT, L1, SPEC, PV)}, "cves": n, "pick_exact": round(ok_n / n, 4),
            "seconds": round(time.time() - t0)}
    with open(OUTP + ".json", "w") as f:
        json.dump(summ, f, indent=1)
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])
