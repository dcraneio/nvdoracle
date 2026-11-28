"""fork_map(fn, n, procs): [fn(0), ..., fn(n - 1)] with each call in a forked worker process.

fn and the data it closes over are inherited by the workers at fork time, not pickled; only results travel back. Workers
ignore Ctrl+C; the parent terminates the pool on any exit, including KeyboardInterrupt. For independent, deterministic work
(TF-IDF fits, model fits, hashing chunks) whose result does not depend on which process computes it."""
import multiprocessing as mp
import os
import signal

_TASK = None


def _ignore_sigint():
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def _call(i):
    return _TASK(i)


def fork_map(fn, n, procs=None):
    global _TASK
    if n <= 1:
        return [fn(i) for i in range(n)]
    _TASK = fn
    pool = mp.get_context("fork").Pool(min(procs or os.cpu_count() or 1, n), initializer=_ignore_sigint)
    try:
        out = pool.map(_call, range(n), chunksize=1)
        pool.close(); pool.join()
        return out
    finally:
        pool.terminate(); _TASK = None
