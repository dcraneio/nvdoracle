"""How much of the machine a run uses.

--cpus N keeps this process and every stage it starts on N of the CPUs it may run on (Linux: os.sched_setaffinity, which child
processes inherit). CPUs are taken L3 domain by L3 domain and core by core, SMT siblings together, so 8 CPUs on a 12-core SMT part
are 4 whole cores on one cache domain. Without --cpus: every CPU the process may run on (which a container or taskset may already
limit).
The reranker stages size themselves from that set (analysis/reranker/gold/cpu_layout.py): one neighbour-search process per physical
core, capped by available memory; LightGBM prediction pools pinned per L3 domain on machines with two or more (a measured profile for
the CPU where one exists, a rule otherwise), else RR_PROCS workers of RR_JOBS threads (at most 8 threads per worker). Thread and
worker counts do not change any output.
Where affinity cannot be set (macOS), --cpus caps the worker and thread counts instead."""
import os

from analysis.reranker.gold import cpu_layout as CL

HAS_AFFINITY = hasattr(os, "sched_setaffinity")


def restrict(n):
    """keep this process (and its children) on n CPUs; None or 0 = no change"""
    if not n or not HAS_AFFINITY:
        return
    allowed = os.sched_getaffinity(0)
    if not 0 < n <= len(allowed):
        raise SystemExit(f"--cpus {n}: this process may run on {len(allowed)} CPUs")
    topo = CL.topology()
    order = [c for _, cores in topo for core in cores for c in core] if topo else sorted(allowed)
    os.sched_setaffinity(0, order[:n])


def cpu_count(cap=None):
    n = len(os.sched_getaffinity(0)) if HAS_AFFINITY else (os.cpu_count() or 1)
    return min(n, cap) if cap else n


def stage_env(cap=None):
    """the RR_* and OMP_NUM_THREADS settings for the stages, and a one-line description"""
    line = CL.env_exports()  # a pinned layout for machines with two or more L3 domains, else ''
    if line:
        env = dict(kv.split("=", 1) for kv in line.split()[1:])
        return env, "pinned: %s workers x %s threads" % (env["RR_PROCS"], env["RR_JOBS"])
    n = cpu_count(cap); t = min(8, n); p = max(1, n // t)
    env = {"RR_PIN": "off", "RR_PROCS": str(p), "RR_JOBS": str(t), "OMP_NUM_THREADS": str(t)}
    if cap and not HAS_AFFINITY:
        env.update(RR_NB_PROCS=str(n), RR_TABLE_PROCS=str(n))
    return env, "unpinned: %d workers x %d threads" % (p, t)


def describe():
    mem = None
    try:
        with open("/proc/meminfo") as f:
            mem = round(next(int(l.split()[1]) for l in f if l.startswith("MemAvailable:")) / 1e6, 1)
    except (OSError, StopIteration):
        pass
    return {"cpus": cpu_count(), "physical_cores": CL.physical_cores(), "cpu_model": CL.cpu_model(), "mem_available_gb": mem}
