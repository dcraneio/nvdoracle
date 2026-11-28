"""Nearest-neighbour search over TF-IDF descriptions for the analysis scripts, bit-identical to the scipy path it replaces.

The scripts compare descriptions with a pool of descriptions: S = (A @ B.T).toarray() in row blocks, then an argmax or a top-k
per row. scipy's csr_matmat computes each output entry as a float32 running sum, sums[k] += a * b, over the nonzeros of the A
row in their stored order. The kernels here add the same float32 products in the same order into a dense float32 row, so
every entry equals scipy's, without scipy's size pass, its sparse output or the dense copy; only the per-row answer leaves
the kernel. Rows run in parallel (numba prange) and are independent, so the thread count does not change any value.

  rows_argmax(A, B, self_col)   first index of each row's maximum of A @ B.T, as np.argmax per row. self_col[i] >= 0 sets that
                                column of row i to -1 first (a CVE excluded from its own search).
  rows_dense(A, B, self_col)    the dense float32 rows, with the same exclusion.
  rows_topk_at_least(A, B, self_col, k, sim)
                                per row, [(column, value), ...] for the columns of np.argpartition(-S, k)[:, :k] whose value is
                                >= sim, in that order. A kernel first finds the rows with any entry >= sim (sim compared in
                                float32, as numpy compares a float32 entry with a Python float); only those rows are built dense
                                and partitioned, row by row (numpy partitions each row on its own, so the result and its order
                                are the block's).
  tfidf_many(jobs)              TfidfVectorizer fits run side by side in worker processes, one job per process; each job is
                                (params, fit_texts, transform_texts or None) and returns (X_fit, X_transform or None) exactly as
                                fit_transform / transform in the parent would.

A and B are scipy CSR float32 matrices over the same features. numba compiles each kernel on first use (about a second);
nothing is written to disk. tfidf_many runs on analysis.forkpool.fork_map (workers ignore Ctrl+C, the pool is torn down on
any exit)."""
import numpy as np
from numba import njit, prange

from analysis.forkpool import fork_map

CHUNKS = 512  # contiguous row chunks per kernel call; each chunk reuses one scratch row


def _bt(B):
    """B.T in CSR form (feature -> rows of B): the operand scipy converts B.T to before csr_matmat."""
    c = B.tocsc()
    return c.indptr, c.indices, c.data


@njit(nogil=True)
def _row(i, ap, aj, ax, bp, bj, bx, acc):
    for jj in range(ap[i], ap[i + 1]):
        k = aj[jj]; v = ax[jj]
        for kk in range(bp[k], bp[k + 1]):
            acc[bj[kk]] += v * bx[kk]


@njit(parallel=True)
def _argmax_kernel(ap, aj, ax, bp, bj, bx, n_out, self_col, out):
    n = ap.shape[0] - 1; nt = min(n, CHUNKS)
    for t in prange(nt):
        acc = np.zeros(n_out, np.float32)
        for i in range(t * n // nt, (t + 1) * n // nt):
            _row(i, ap, aj, ax, bp, bj, bx, acc)
            if self_col[i] >= 0:
                acc[self_col[i]] = np.float32(-1.0)
            best = acc[0]; bi = 0
            for j in range(1, n_out):
                if acc[j] > best:
                    best = acc[j]; bi = j
            out[i] = bi
            acc[:] = 0


@njit(parallel=True)
def _dense_kernel(ap, aj, ax, bp, bj, bx, self_col, out):
    for i in prange(ap.shape[0] - 1):
        _row(i, ap, aj, ax, bp, bj, bx, out[i])
        if self_col[i] >= 0:
            out[i, self_col[i]] = np.float32(-1.0)


@njit(parallel=True)
def _any_at_least_kernel(ap, aj, ax, bp, bj, bx, n_out, self_col, sim, out):
    n = ap.shape[0] - 1; nt = min(n, CHUNKS)
    for t in prange(nt):
        acc = np.zeros(n_out, np.float32)
        for i in range(t * n // nt, (t + 1) * n // nt):
            _row(i, ap, aj, ax, bp, bj, bx, acc)
            if self_col[i] >= 0:
                acc[self_col[i]] = np.float32(-1.0)
            hit = False
            for j in range(n_out):
                if acc[j] >= sim:
                    hit = True
                    break
            out[i] = hit
            acc[:] = 0


def _prep(A, B, self_col):
    A = A.tocsr(); B = B.tocsr()
    if A.dtype != np.float32 or B.dtype != np.float32 or A.shape[1] != B.shape[1]:
        raise ValueError("A and B must be float32 CSR over the same features")
    sc = np.full(A.shape[0], -1, np.int64) if self_col is None else np.asarray(self_col, np.int64)
    return A, B, sc


def rows_argmax(A, B, self_col=None):
    A, B, sc = _prep(A, B, self_col)
    out = np.empty(A.shape[0], np.int64)
    if A.shape[0]:
        _argmax_kernel(A.indptr, A.indices, A.data, *_bt(B), B.shape[0], sc, out)
    return out


def rows_dense(A, B, self_col=None, _bt_cache=None):
    A, B, sc = _prep(A, B, self_col)
    out = np.zeros((A.shape[0], B.shape[0]), np.float32)
    if A.shape[0]:
        _dense_kernel(A.indptr, A.indices, A.data, *(_bt_cache or _bt(B)), sc, out)
    return out


def rows_topk_at_least(A, B, self_col, k, sim, block=1000):
    A, B, sc = _prep(A, B, self_col)
    n = A.shape[0]; bt = _bt(B); hit = np.zeros(n, np.bool_)
    if n:
        _any_at_least_kernel(A.indptr, A.indices, A.data, *bt, B.shape[0], sc, np.float32(sim), hit)
    res = [[] for _ in range(n)]; rows = np.flatnonzero(hit)
    for s in range(0, len(rows), block):
        rs = rows[s:s + block]; S = rows_dense(A[rs], B, sc[rs], bt); top = np.argpartition(-S, k, axis=1)[:, :k]
        for r_, Srow, js in zip(rs.tolist(), S, top):
            res[r_] = [(int(j), Srow[j]) for j in js if Srow[j] >= sim]
    return res


def tfidf_many(jobs, procs=None):
    """[(params, fit_texts, transform_texts or None), ...] -> [(X_fit, X_transform or None), ...], one worker process per job."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    jobs = list(jobs)
    def fit(i):
        params, fit_texts, transform_texts = jobs[i]
        vec = TfidfVectorizer(**params); X = vec.fit_transform(fit_texts)
        return X, (vec.transform(transform_texts) if transform_texts is not None else None)
    return fork_map(fit, len(jobs), procs or len(jobs))
