#!/usr/bin/env python3
"""Run the bake-off tuning trials on the desktop, detached, in the set order.

Usage (on the desktop host, stdlib only):  python3 run_queue.py <queue.json> [--dry-run]

Phase 1: lanes phase1_gpu0 and phase1_gpu1 run concurrently (one trial at a time per card).
Phase 2: phase2_both runs after both phase-1 lanes finish (two-card trials).
Per trial: skipped if final/summary.json exists; resumed (--resume) if ckpt_last/state.pt
exists; otherwise a partial directory from an earlier attempt is renamed aside
(<dir>.aborted-<utc>) and the trial starts fresh (two-card trials cannot resume).
Each trial runs in its own container via launch.sh; the queue waits on it and records the
exit code. Ctrl+C / SIGTERM: stop launching, send SIGTERM to running containers (training
saves its state and exits), wait up to 180 s, then exit. Everything goes to queue.log and
queue_state.json next to queue.json.
"""
import datetime, json, os, signal, subprocess, sys, threading, time

qpath = sys.argv[1]; DRY = "--dry-run" in sys.argv
Q = json.load(open(qpath, encoding="utf-8"))
BASE = os.path.dirname(os.path.abspath(qpath))
LOG = os.path.join(BASE, "queue.log"); STATE = os.path.join(BASE, "queue_state.json")
STOP = threading.Event(); LOCK = threading.Lock(); RUNNING = {}; state = {"trials": {}}
if os.path.exists(STATE):
    state = json.load(open(STATE, encoding="utf-8"))


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg):
    with LOCK:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (utc(), msg))
        print("%s %s" % (utc(), msg), flush=True)


def save(name, **kw):
    with LOCK:
        state["trials"].setdefault(name, {}).update(kw)
        json.dump(state, open(STATE + ".part", "w", encoding="utf-8"), indent=1)
        os.replace(STATE + ".part", STATE)


def run_trial(t):
    cfg = json.load(open(t["config"], encoding="utf-8")); out = cfg["out_dir"]
    if os.path.exists(os.path.join(out, "final", "summary.json")):
        log("skip %s (complete)" % t["name"]); return 0
    extra = ""
    if os.path.exists(os.path.join(out, "ckpt_last", "state.pt")):
        extra = "--resume"
    elif os.path.exists(out) and os.listdir(out):
        aside = "%s.aborted-%s" % (out, utc().replace(":", ""))
        os.rename(out, aside); log("moved partial %s -> %s" % (out, aside))
    os.makedirs(out, exist_ok=True)
    cname = "nvdo-" + t["name"].replace(".", "_")
    subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
    cmd = ["bash", os.path.join(Q["code_dir"], "harness", "launch.sh"), Q["code_dir"], t["config"], t["gpus"], cname] + ([extra] if extra else [])
    log("start %s gpus=%s %s" % (t["name"], t["gpus"], extra))
    save(t["name"], started_utc=utc(), status="running", resume=bool(extra))
    if DRY:
        log("dry-run: " + " ".join(cmd)); save(t["name"], status="dry-run"); return 0
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        log("launch failed %s: %s" % (t["name"], r.stderr.strip()[-500:])); save(t["name"], status="launch-failed"); return 1
    with LOCK:
        RUNNING[cname] = t["name"]
    code = int(subprocess.run(["docker", "wait", cname], capture_output=True, text=True).stdout.strip() or -1)
    with LOCK:
        RUNNING.pop(cname, None)
    subprocess.run(["docker", "logs", cname], stdout=open(os.path.join(out, "container.log"), "w"), stderr=subprocess.STDOUT)
    subprocess.run(["docker", "rm", cname], capture_output=True)
    status = "done" if code == 0 else "interrupted" if code == 130 else "failed"
    log("end %s exit=%d status=%s" % (t["name"], code, status)); save(t["name"], ended_utc=utc(), exit=code, status=status)
    return code


def lane(name, trials):
    for t in trials:
        if STOP.is_set():
            log("lane %s stopping before %s" % (name, t["name"])); return
        try:
            run_trial(t)
        except Exception as e:  # noqa: BLE001  -- a queue error fails that trial, never the lane silently
            log("queue error on %s: %r" % (t["name"], e)); save(t["name"], status="queue-error", error=repr(e))
    log("lane %s finished" % name)


def on_signal(*_):
    if STOP.is_set():
        return
    STOP.set(); log("stop requested; sending SIGTERM to running containers")
    with LOCK:
        names = list(RUNNING)
    for c in names:
        subprocess.run(["docker", "kill", "--signal", "TERM", c], capture_output=True)


signal.signal(signal.SIGINT, on_signal); signal.signal(signal.SIGTERM, on_signal)
log("queue start %s%s" % (qpath, " (dry run)" if DRY else ""))
threads = []
try:
    for ln in ("phase1_gpu0", "phase1_gpu1"):
        th = threading.Thread(target=lane, args=(ln, Q["lanes"][ln])); th.start(); threads.append(th)
    for th in threads:
        while th.is_alive():
            th.join(timeout=1)
    if not STOP.is_set():
        lane("phase2_both", Q["lanes"]["phase2_both"])
finally:
    if STOP.is_set():
        deadline = time.time() + 180
        while time.time() < deadline:
            with LOCK:
                if not RUNNING:
                    break
            time.sleep(2)
        with LOCK:
            left = list(RUNNING)
        for c in left:
            subprocess.run(["docker", "kill", c], capture_output=True)
        log("queue exit after stop; containers still running at deadline and killed: %s" % left)
    else:
        c = {}
        for v in state["trials"].values():
            c[v.get("status")] = c.get(v.get("status"), 0) + 1
        log("queue complete: %s" % json.dumps(c))
