"""Pick and runner-up vectors of the locked pick (kernel spec expert for kernel CVEs, level-1 experts otherwise) from the candidate
offsets the expert stages record and the table's candidates.npy (2026-10-18, speed work 2026-10-24).
Writes OUT_CVES (id, family, fold, pick, runner_up) and OUT_JSON (CVEs; CVEs whose candidate count differs from the level-1 file's).
Usage: python analysis/reranker/gold/pick_vectors.py OUT_CVES OUT_JSON L1_CVES SPEC_CVES TABLE_NPZ CANDIDATES_NPY"""
import gzip, json, sys

import numpy as np

from analysis.reranker.gold.common import M, VALUES, by_id, vs


def main(argv):
    OUTC, OUTJ, L1, SPEC, TAB, CANDF = argv
    d = np.load(TAB, allow_pickle=True); tid = [str(x) for x in d["train_ids"]]; g = d["gtrain"].astype(np.int64)
    starts = np.r_[0, np.flatnonzero(np.diff(g)) + 1, len(g)]; CAND = np.load(CANDF)
    if not np.all(g[starts[:-1]] == np.arange(len(tid))) or CAND.shape != (len(g), 8):
        raise SystemExit("table rows and candidates do not line up")
    rows = {c: (int(starts[i]), int(starts[i + 1])) for i, c in enumerate(tid)}
    l1 = by_id(L1); sp = by_id(SPEC); st = {"cves": 0, "n_cand_mismatch": 0}
    with gzip.open(OUTC, "wt") as fo:
        for c, r in l1.items():
            a, b = rows[c]; cs = [tuple(VALUES[m][CAND[k, mi]] for mi, m in enumerate(M)) for k in range(a, b)]
            st["cves"] += 1; st["n_cand_mismatch"] += len(cs) != r["n_cand"]
            pr, rr = sp[c]["pick_row"], sp[c]["runner_row"]
            fo.write(json.dumps({"id": c, "family": r["family"], "fold": r["fold"], "pick": vs(cs[pr]), "runner_up": vs(cs[rr]) if rr >= 0 else None}) + "\n")
    with open(OUTJ, "w") as f:
        json.dump(st, f, indent=1)
    print(json.dumps(st))


if __name__ == "__main__":
    main(sys.argv[1:])
