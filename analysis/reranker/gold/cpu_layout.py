"""CPU layout for the reranker's LightGBM fit pools and the core counts of its other parallel steps (2026-10-24;
chiplet pinning, architecture aware).

Topology (Linux sysfs): an L3 domain = the CPUs sharing one L3 cache (a CCD/CCX on Ryzen, Threadripper, EPYC); a core = one SMT
sibling group; a domain's physical CPUs = the lowest-numbered sibling of each core. Only CPUs this process may run on are used.
Thread count does not change LightGBM output (1-12 threads bit-identical, 2026-10-18); pinning only places threads.

Layout (RR_PIN=l3): workers per L3 domain, each pinned to its CPUs. RR_PIN_SMT=1 puts a worker on its cores' SMT siblings too (threads
= all its CPUs); RR_PIN_SPLIT=k splits every domain's cores into k contiguous groups, one worker each (default 1); RR_PIN_AVOID=<cpu
list> removes every core containing one of those CPUs. No layout (pool() is a plain fork pool and the RR_* settings stand) when RR_PIN
is not l3, without os.sched_setaffinity (macOS), when sysfs cannot be read, or with fewer than two L3 domains.
Default (no probe; a measured profile where one exists, a rule elsewhere): `env` with RR_PIN unset or
"auto" uses the PROFILES entry for this CPU model (measured), else on a machine with two or more L3 domains: SMT siblings on (if
present), each domain split into workers of about RULE_CORES_PER_WORKER cores (unmeasured; labelled "rule"), else unpinned.
RR_PIN=off forces unpinned.
Measured 2026-10-24 on the desktop (Ryzen 9 5900X, 2 CCDs x 6 cores, SMT), fold 0's 28 expert jobs, model cache off, identical picks in
every layout: unpinned 3x8 259.19 s, unpinned 4x6 251.62 s, pinned 2x12 SMT 233.87 s, pinned 4x6 SMT 226.87 s (-12.47%).
Usage: python analysis/reranker/gold/cpu_layout.py show | env | selftest
  show      JSON: CPU model, automatic choice, topology, layout
  env       shell exports for the fit stages (RR_PIN RR_PIN_SMT RR_PIN_SPLIT RR_PROCS RR_JOBS RR_BIG RR_SMALL OMP_NUM_THREADS);
            prints nothing when the machine gets no layout
  selftest  pinned pool, one small LightGBM fit per worker; every thread's allowed CPUs (JSON); exit 1 on a violation"""
import json, multiprocessing as mp, os, signal, sys

SYS = "/sys/devices/system/cpu"
PROFILES = {  # CPU model (as /proc/cpuinfo names it) -> measured best fit layout
    "AMD Ryzen 9 5900X 12-Core Processor": {"smt": 1, "split": 2, "measured": "2026-10-24 desktop, fold-0 expert jobs, pinned 4x6 SMT -12.47% vs unpinned 3x8"},
}
RULE_CORES_PER_WORKER = 3


def cpulist(s):
    out = set()
    for part in s.strip().split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-"); out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(part))
    return out


def _read(p):
    with open(p) as f:
        return f.read().strip()


def topology():
    """[(l3 cpus, [core sibling tuples])] over this process's allowed CPUs, or None if sysfs cannot say"""
    if not hasattr(os, "sched_getaffinity"):
        return None
    allowed = os.sched_getaffinity(0); doms = {}
    try:
        for c in sorted(allowed):
            l3 = None; d = f"{SYS}/cpu{c}/cache"
            for idx in sorted(x for x in os.listdir(d) if x.startswith("index")):
                if _read(f"{d}/{idx}/level") == "3" and _read(f"{d}/{idx}/type") in ("Unified", "Data"):
                    l3 = tuple(sorted(cpulist(_read(f"{d}/{idx}/shared_cpu_list")))); break
            if l3 is None:
                return None
            sib = tuple(sorted(cpulist(_read(f"{SYS}/cpu{c}/topology/thread_siblings_list")) & allowed))
            doms.setdefault(l3, set()).add(sib)
    except OSError:
        return None
    return [(l3, sorted(cores)) for l3, cores in sorted(doms.items())]


def cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            return next(line.split(":", 1)[1].strip() for line in f if line.startswith("model name"))
    except (OSError, StopIteration):
        return None


def auto_choice():
    """(RR_PIN_SMT, RR_PIN_SPLIT, source) for this machine, or None for unpinned"""
    if not hasattr(os, "sched_setaffinity"):
        return None
    topo = topology()
    if not topo or len(topo) < 2:
        return None
    prof = PROFILES.get(cpu_model() or "")
    if prof:
        return prof["smt"], prof["split"], "measured profile: " + prof["measured"]
    smt = int(max(len(c) for _, cores in topo for c in cores) > 1); cores = min(len(cores) for _, cores in topo)
    return smt, max(1, round(cores / RULE_CORES_PER_WORKER)), f"rule (unmeasured on this CPU): SMT {'on' if smt else 'n/a'}, ~{RULE_CORES_PER_WORKER} cores per worker"


def layout(force=False):
    """with RR_PIN=l3 (or force): {"domains": [cpu lists, one per worker], "procs", "threads", "avoid", "smt", "split"}, or None"""
    if not (force or os.environ.get("RR_PIN") == "l3") or not hasattr(os, "sched_setaffinity"):
        return None
    topo = topology()
    if not topo:
        return None
    avoid = cpulist(os.environ.get("RR_PIN_AVOID", "")); smt = os.environ.get("RR_PIN_SMT", "0") == "1"
    k = max(1, int(os.environ.get("RR_PIN_SPLIT", "1"))); doms = []
    for _, cores in topo:
        cores = [core for core in cores if not set(core) & avoid]
        if len(cores) < k:
            continue
        e = [round(i * len(cores) / k) for i in range(k + 1)]
        for a, b in zip(e[:-1], e[1:]):
            doms.append(sorted(c for core in cores[a:b] for c in (core if smt else core[:1])))
    if len(topo) < 2 or not doms:
        return None
    return {"domains": doms, "procs": len(doms), "threads": min(len(d) for d in doms), "avoid": sorted(avoid), "smt": smt, "split": k}


def physical_cores():
    """cores this process may run on (one per SMT sibling group); os.cpu_count() where sysfs cannot be read (macOS)"""
    try:
        allowed = os.sched_getaffinity(0)
        return len({tuple(sorted(cpulist(_read(f"{SYS}/cpu{c}/topology/thread_siblings_list")) & allowed)) for c in allowed})
    except (AttributeError, OSError):
        return os.cpu_count() or 1


def nb_block(n, procs, per_proc=4):
    """query rows per neighbour-search block: n split into per_proc blocks per worker, so no worker is left with a short last round.
    A query's neighbours depend only on its own similarity row, so the block size does not change any result."""
    return max(1, -(-n // (procs * per_proc)))


def nb_procs(gb_per_proc=3.0):
    """processes for a neighbour search: one per physical core, capped so each 1000-query block (dense similarity rows plus the sparse
    product, ~2-3 GB at 138k pool rows) fits in MemAvailable; RR_NB_PROCS overrides"""
    if os.environ.get("RR_NB_PROCS"):
        return max(1, int(os.environ["RR_NB_PROCS"]))
    p = physical_cores()
    try:
        with open("/proc/meminfo") as f:
            avail = next(int(line.split()[1]) for line in f if line.startswith("MemAvailable:")) / 1e6
        p = min(p, max(1, int(avail / gb_per_proc)))
    except (OSError, StopIteration):
        pass
    return p


def _worker_init(ctr, doms, init, initargs):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    with ctr.get_lock():
        i = ctr.value; ctr.value += 1
    os.sched_setaffinity(0, doms[i % len(doms)])
    if init is not None:
        init(*initargs)


def pool(n, threads, initializer=None, initargs=()):
    """fork pool of n workers; with a layout, worker k is pinned to domain k and threads must equal the layout's thread count"""
    C = mp.get_context("fork"); L = layout()
    if L is None:
        return C.Pool(n, initializer=initializer, initargs=initargs)
    if n > L["procs"] or int(threads) != L["threads"]:
        raise SystemExit(f"cpu_layout: pool of {n} workers x {threads} threads, layout has {L['procs']} domains x {L['threads']} CPUs "
                         "(set the RR_* settings from 'cpu_layout.py env')")
    return C.Pool(n, initializer=_worker_init, initargs=(C.Value("i", 0), L["domains"][:n], initializer, initargs))


def _thread_cpus():
    out = {}
    for t in os.listdir("/proc/self/task"):
        with open(f"/proc/self/task/{t}/status") as f:
            for line in f:
                if line.startswith("Cpus_allowed_list:"):
                    out[t] = sorted(cpulist(line.split(":", 1)[1]))
    return out


def _selftest_job(seed):
    import numpy as np, lightgbm as lgb
    rs = np.random.RandomState(seed); X = rs.rand(40000, 30).astype(np.float32); y = (X[:, 0] + rs.rand(40000) > 1).astype(int)
    lgb.LGBMClassifier(n_estimators=30, num_leaves=31, n_jobs=int(os.environ["RR_JOBS"]), verbose=-1, deterministic=True,
                       force_col_wise=True).fit(X, y)
    return os.getpid(), sorted(os.sched_getaffinity(0)), _thread_cpus()


def env_exports():
    """the export line for the fit stages, or '' (with the reason on stderr)"""
    mode = os.environ.get("RR_PIN", "auto") or "auto"
    if mode == "off":
        print("# cpu_layout: RR_PIN=off -> unpinned", file=sys.stderr); return ""
    if mode == "auto":
        ch = auto_choice()
        if ch is None:
            print("# cpu_layout: no pinned layout for this machine -> unpinned", file=sys.stderr); return ""
        os.environ.update(RR_PIN_SMT=str(ch[0]), RR_PIN_SPLIT=str(ch[1])); print("# cpu_layout: " + ch[2], file=sys.stderr)
    L = layout(force=True)
    if not L:
        return ""
    p, t = L["procs"], L["threads"]
    return f"export RR_PIN=l3 RR_PIN_SMT={int(L['smt'])} RR_PIN_SPLIT={L['split']} RR_PROCS={p} RR_JOBS={t} RR_BIG={p}x{t} RR_SMALL={p}x{t} OMP_NUM_THREADS={t}"


def selftest():
    L = layout()
    if not L:
        raise SystemExit("selftest needs RR_PIN=l3 and a machine with two or more L3 domains")
    os.environ["RR_JOBS"] = str(L["threads"]); P = pool(L["procs"], L["threads"])
    try:
        res = P.map(_selftest_job, range(L["procs"]), chunksize=1); P.close(); P.join()
    finally:
        P.terminate()
    bad = []; seen = []
    for pid, aff, th in res:
        if not any(sorted(d) == aff for d in L["domains"]):
            bad.append((pid, "process affinity is not a domain", aff))
        for t, cpus in th.items():
            if not set(cpus) <= set(aff):
                bad.append((pid, t, cpus))
        seen.append(tuple(aff))
    ok = not bad and len(set(seen)) == len(seen)
    print(json.dumps({"layout": L, "workers": [{"pid": p, "affinity": a, "threads": len(t), "thread_cpus": sorted({tuple(v) for v in t.values()})}
                                                 for p, a, t in res], "violations": bad, "distinct_domains": len(set(seen)), "ok": ok}, indent=1))
    return 0 if ok else 1


def main(argv):
    cmd = argv[0] if argv else "show"
    if cmd == "show":
        print(json.dumps({"cpu_model": cpu_model(), "auto_choice": auto_choice(), "topology": topology(),
                          "layout": layout() if os.environ.get("RR_PIN") == "l3" else "RR_PIN not set", "layout_if_l3": layout(force=True)}, indent=1))
        return 0
    if cmd == "env":
        line = env_exports()
        if line:
            print(line)
        return 0
    if cmd == "selftest":
        return selftest()
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
