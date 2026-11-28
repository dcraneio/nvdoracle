#!/usr/bin/env python3
"""Per-source section cache for the per-source scorer (the gold cache build; 2026-10-24, a speed rewrite that
reproduces the earlier cache builder's outputs exactly: ids.bin, keys.txt,
offs/lens/full_lens.npy, rows.jsonl.gz content).
OUT_DIR gets the token ids of every distinct section text (ModernBERT-large tokenizer, no special tokens, no truncation; stored
capped at CAP tokens), keys.txt (sha1 of each text, in first-seen order), offs/lens/full_lens.npy, rows.jsonl.gz (one row per input
section: cve, key index, stage, host, kind, url, rank, near-duplicate flag) and build_summary.json.
- --from-cache DIR: texts already in a tok_cache-format token cache (the cleaner's, same tokenizer and settings) are copied from it;
  only texts missing from it are tokenized. Without the flag every text is tokenized.
- Reading: JSON parsing and sha1 keys run on forked workers in file order (ordered imap); files read and written through
  harness/refs/gzpipe.py.
- Near-duplicates: within a CVE in file order, 5-token windows at every 2nd position of the STORED (capped) ids, Jaccard >= 0.8
  against an earlier kept section; each window kept as its exact 20 bytes; CVE batches on all cores.
Workers ignore SIGINT; pools torn down in finally.
  python harness/refs/build_section_cache.py OUT_DIR CAP SECTIONS_FILE [SECTIONS_FILE ...] [--from-cache DIR]
  (BUILD_WORKERS, default all cores)"""
import collections, gc, hashlib, json, multiprocessing as mp, os, signal, sys, time

import numpy as np

from harness.refs import gzpipe

TOK = os.path.join(os.environ.get("HF_HOME") or os.path.expanduser("~/.cache/huggingface"),  # the ModernBERT-large snapshot
                   "hub/models--answerdotai--ModernBERT-large/snapshots/45bb4654a4d5aaff24dd11d4781fa46d39bf8c13/tokenizer.json")
W = int(os.environ.get("BUILD_WORKERS", os.cpu_count() or 4))
# per-run state, set by main() before the pools fork
SRC_IDX = {}
IDS = OFFS = LENS = None


def _init():
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def _pool():
    return mp.get_context("fork").Pool(W, initializer=_init)


def _row(l):
    r = json.loads(l); t = r["text"]; k = hashlib.sha1(t.encode("utf-8")).hexdigest()
    return (r["cve"], k, r["stage"], r.get("host") or "", r.get("kind") or "", r.get("url") or "", r.get("rank")), (None if k in SRC_IDX else t)


def _sh(i):
    n = int(LENS[i])
    if n >= 5:
        w = np.lib.stride_tricks.sliding_window_view(np.asarray(IDS[OFFS[i]:OFFS[i] + n]), 5)[0:max(1, n - 4):2]
        return ("w", np.unique(np.ascontiguousarray(w).view(np.dtype((np.void, 20))).ravel()))
    return ("s", np.asarray(IDS[OFFS[i]:OFFS[i] + n]).tobytes())


def _dups(batch):
    out = []
    for c, rr in batch:
        seen = []
        for row, i in rr:
            sh = _sh(i); dup = False
            for x in seen:
                if x[0] != sh[0]:
                    continue  # a whole-run element never equals a window element
                if sh[0] == "s":
                    if x[1] == sh[1]:
                        dup = True; break
                else:
                    inter = len(np.intersect1d(x[1], sh[1], assume_unique=True))
                    if inter / max(1, len(x[1]) + len(sh[1]) - inter) >= 0.8:
                        dup = True; break
            if dup:
                out.append(row); continue
            seen.append(sh)
    return out


def main():
    global SRC_IDX, IDS, OFFS, LENS
    a = sys.argv[1:]; SRC = None
    if "--from-cache" in a:
        i = a.index("--from-cache"); SRC = a[i + 1]; del a[i:i + 2]
    OUT, CAP, FILES = a[0], int(a[1]), a[2:]
    os.makedirs(OUT, exist_ok=True); t0 = time.time()
    if SRC:
        with open(os.path.join(SRC, "keys.txt")) as f:
            ks = f.read().split()
        SRC_IDX = {k: i for i, k in enumerate(ks)}; del ks
        s_lens = np.load(os.path.join(SRC, "lens.npy")); s_offs = np.load(os.path.join(SRC, "offs.npy"))
        s_ids = np.memmap(os.path.join(SRC, "ids.bin"), dtype=np.uint32, mode="r")
        if not (len(s_lens) == len(SRC_IDX) and int(s_lens.sum()) == len(s_ids)):
            raise SystemExit("source cache files disagree")
    meta = []; texts = {}; first = {}
    pool = _pool()
    try:
        for fp in FILES:
            with gzpipe.open_read(fp) as f:
                for m, t in pool.imap(_row, f, chunksize=1024):
                    meta.append(m); k = m[1]
                    if k not in first:
                        first[k] = len(first); texts[k] = t
        pool.close(); pool.join()
    finally:
        pool.terminate()
    keys = list(first); idx = first
    print("rows", len(meta), "unique texts", len(keys), round(time.time() - t0), "s", flush=True)
    lens = np.zeros(len(keys), np.int64); full = np.zeros(len(keys), np.int64); offs = np.zeros(len(keys), np.int64)
    miss = [i for i, k in enumerate(keys) if texts[k] is not None]; reused = len(keys) - len(miss)
    tok_ids = {}
    if miss:
        from tokenizers import Tokenizer
        tok = Tokenizer.from_file(TOK); tok.no_padding(); tok.no_truncation()
        for b0 in range(0, len(miss), 2000):
            bb = miss[b0:b0 + 2000]
            for i, e in zip(bb, tok.encode_batch([texts[keys[i]] for i in bb], add_special_tokens=False)):
                tok_ids[i] = np.asarray(e.ids, np.uint32)
        print("tokenized", len(miss), "texts not in the source cache", round(time.time() - t0), "s", flush=True)
    del texts
    pos = 0
    with open(os.path.join(OUT, "ids.bin"), "wb") as fo:
        buf = []; nb = 0
        for i, k in enumerate(keys):
            if i in tok_ids:
                a_ = tok_ids.pop(i); fl = len(a_)
            else:
                j = SRC_IDX[k]; fl = int(s_lens[j]); a_ = s_ids[s_offs[j]:s_offs[j] + min(fl, CAP)]
            n = min(fl, CAP); offs[i] = pos; lens[i] = n; full[i] = fl; pos += n; buf.append(a_[:n]); nb += n
            if nb >= 1 << 24:
                fo.write(np.concatenate(buf).astype(np.uint32, copy=False).tobytes()); buf = []; nb = 0
        if buf:
            fo.write(np.concatenate(buf).astype(np.uint32, copy=False).tobytes())
    with open(os.path.join(OUT, "keys.txt"), "w") as f:
        f.write("\n".join(keys) + "\n")
    np.save(os.path.join(OUT, "offs.npy"), offs); np.save(os.path.join(OUT, "lens.npy"), lens); np.save(os.path.join(OUT, "full_lens.npy"), full)
    print("ids", int(pos), "stored,", int(full.sum()), "full;", reused, "texts from the source cache,", len(miss), "tokenized", round(time.time() - t0), "s", flush=True)
    IDS = np.memmap(os.path.join(OUT, "ids.bin"), dtype=np.uint32, mode="r"); OFFS, LENS = offs, lens
    per = collections.defaultdict(list)
    for row, m in enumerate(meta):
        per[m[0]].append((row, idx[m[1]]))
    multi = [(c, rr) for c, rr in per.items() if len(rr) > 1]; B = max(1, len(multi) // (W * 8))
    dup = np.zeros(len(meta), bool)
    gc.freeze()  # keep forked dedup workers from copying the parent's objects
    pool = _pool()
    try:
        for out in pool.imap_unordered(_dups, [multi[j:j + B] for j in range(0, len(multi), B)]):
            dup[out] = True
        pool.close(); pool.join()
    finally:
        pool.terminate()
    print("near-duplicates", int(dup.sum()), round(time.time() - t0), "s", flush=True)
    with gzpipe.open_write(os.path.join(OUT, "rows.jsonl.gz"), level=9) as fo:
        for row, m in enumerate(meta):
            fo.write(json.dumps({"row": row, "cve": m[0], "key_idx": idx[m[1]], "stage": m[2], "host": m[3], "kind": m[4], "url": m[5], "rank": m[6], "dup": bool(dup[row])}) + "\n")
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    s = {"files": FILES, "cap": CAP, "rows": len(meta), "unique_texts": len(keys), "stored_ids": int(pos), "full_tokens": int(full.sum()),
         "near_duplicate_rows": int(dup.sum()), "texts_over_cap": int((full > CAP).sum()), "seconds": round(time.time() - t0),
         "script_sha256": own, "from_cache": SRC, "texts_from_cache": reused, "texts_tokenized": len(miss)}
    with open(os.path.join(OUT, "build_summary.json"), "w") as f:
        json.dump(s, f, indent=1)
    print(json.dumps(s), flush=True)


if __name__ == "__main__":
    main()
