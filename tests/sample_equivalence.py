"""Sample check of the production masker and leak auditor against a reference teacher build (2026-10-25).

Takes every N-th distinct text of the reference build (by text hash, so the sample is the same on every run), masks it with
teacher/masker.py and compares the masked text and counts with the reference mask cache; then audits each reference masked
text with teacher/store/audit_layer.py's kernel and compares with the reference audit cache. Single process. A full build
compared by tests/compare_build.py is the full proof; this is the quick check before one.
Usage (repo root on PYTHONPATH): python tests/sample_equivalence.py REF_TEACHER_DIR OUT.json [--every N]"""
import argparse, glob, json, os, time

import duckdb

from teacher import masker
from teacher.store import audit_layer


def one(pattern):
    hits = glob.glob(pattern)
    if len(hits) != 1:
        raise SystemExit(f"{pattern}: {len(hits)} matches")
    return hits[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ref"); ap.add_argument("out"); ap.add_argument("--every", type=int, default=100)
    a = ap.parse_args()
    S = os.path.join(a.ref, "store")
    texts = one(os.path.join(S, "clean", "*", "texts.parquet"))
    mcache = os.path.join(one(os.path.join(S, "mask", "*")), "part-*.parquet")
    acache = os.path.join(one(os.path.join(S, "audit", "*")), "part-*.parquet")
    con = duckdb.connect()
    pick = f"hash(thash) % {a.every} = 0"
    rows = con.execute(f"""SELECT t.thash, t.text, m.text, m.masked FROM read_parquet('{texts}') t
                           JOIN read_parquet('{mcache}') m USING (thash) WHERE {pick} ORDER BY t.thash""").fetchall()
    t0 = time.time(); masker.kernel(); t_build = time.time() - t0
    t0 = time.time(); mdiff = []
    for h, x, ref_text, ref_counts in rows:
        mt, mc = masker.mask(x)
        if mt != ref_text or mc != json.loads(ref_counts):
            mdiff.append(h)
    t_mask = time.time() - t0
    arows = con.execute(f"""SELECT a.th, m.text, a.hits, a.ex, a.windows, a.ns, a.smask, a.acs, a.anums
                            FROM read_parquet('{acache}') a JOIN (SELECT text_sha256 AS th, any_value(text) AS text FROM read_parquet('{mcache}') GROUP BY 1) m USING (th)
                            WHERE hash(a.th) % {a.every} = 0 ORDER BY a.th""").fetchall()
    t0 = time.time(); audit_layer.kernel(); t_abuild = time.time() - t0
    t0 = time.time(); adiff = []
    for th, x, hits, ex, windows, ns, sm, acs, an in arows:
        (h2, ex2, w2, ns2), (sm2, acs2, an2) = audit_layer.audit(x)
        new = (sorted(h2), json.dumps(ex2, ensure_ascii=False), json.dumps(w2, ensure_ascii=False), ns2, sm2, acs2, an2)
        if new != (sorted(hits), ex, windows, ns, sm, list(acs), list(an)):
            adiff.append(th)
    t_audit = time.time() - t0
    rep = {"reference": a.ref, "every": a.every, "masker_key": masker.key(), "audit_key": audit_layer.key(),
           "mask_texts": len(rows), "mask_differ": len(mdiff), "mask_differ_first": mdiff[:20],
           "audit_texts": len(arows), "audit_differ": len(adiff), "audit_differ_first": adiff[:20],
           "seconds": {"masker_build": round(t_build, 2), "mask": round(t_mask, 2), "audit_build": round(t_abuild, 2), "audit": round(t_audit, 2)}}
    with open(a.out, "w") as f:
        json.dump(rep, f, indent=1)
    print(json.dumps(rep))
    raise SystemExit(0 if not mdiff and not adiff else 1)


if __name__ == "__main__":
    main()
