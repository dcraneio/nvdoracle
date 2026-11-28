"""Boilerplate model for clean_evidence.py (2026-10-11; Tally shared with build_evidence.py 2026-10-25).

From the evidence build's reference documents (blocks = text split on blank lines):
  host furniture   (rev10 builder rule, reused): a block is furniture for its host when the host has >= 20 documents and the
                   block (lower-cased, digits -> #) is on >= max(5, 30%) of them and < 80 chars, or on >= max(5, 80%) at any length
  cross-site lines (after rev4's boiler rule, counted per document, not per CVE): a block of >= 80 chars on >= 500 documents
                   across >= 3 hosts, except blocks starting with rev4's keep prefixes
build_evidence.py --boiler-out tallies the model while it writes the docs (same documents, same order); this module's own
command builds it from an existing docs file:
  python3 teacher/boiler_model.py EVIDENCE_DIR OUT.pkl      (EVIDENCE_DIR/docs.jsonl.gz)
"""
import collections, hashlib, io, json, multiprocessing as mp, os, pickle, re, signal, subprocess, sys, time

KEEP_PREFIX = ("Weakness:", "Impact:", "Statement:", "CVE description:", "In the Linux kernel")


def norm(b):
    return hashlib.md5(re.sub(r"\d+", "#", b.lower()).encode()).digest()[:8]


def doc_keys(text):
    """{block key: (short, long-and-not-kept)} for one document's non-empty blocks"""
    ks = {}
    for b in (b for b in text.split("\n\n") if b.strip()):
        ks[norm(b)] = (len(b) < 80, len(b) >= 80 and not b.startswith(KEEP_PREFIX))
    return ks


class Tally:
    """documents added in order -> the model"""

    def __init__(self):
        self.docs = 0
        self.hostdocs = collections.Counter(); self.freq = collections.defaultdict(collections.Counter)
        self.short = collections.defaultdict(set); self.gdocs = collections.Counter(); self.ghosts = collections.defaultdict(set)

    def add(self, host, ks):
        self.docs += 1; self.hostdocs[host] += 1; fh = self.freq[host]
        for k, (is_short, is_long) in ks.items():
            fh[k] += 1
            if is_short:
                self.short[host].add(k)
            if is_long:
                self.gdocs[k] += 1
                if len(self.ghosts[k]) < 3:
                    self.ghosts[k].add(host)

    def model(self):
        """(host furniture {host: set of keys}, cross-site key set)"""
        host_furn = {}
        for h, c in self.hostdocs.items():
            if c < 20:
                continue
            s = {k for k, v in self.freq[h].items() if (v >= max(5, 0.30 * c) and k in self.short[h]) or v >= max(5, 0.80 * c)}
            if s:
                host_furn[h] = s
        cross = {k for k, v in self.gdocs.items() if v >= 500 and len(self.ghosts[k]) >= 3}
        return host_furn, cross

    def write(self, out, meta):
        """write OUT (pickle: host_furniture, cross_site, meta) and OUT.meta.json; meta gets the model's counts"""
        host_furn, cross = self.model()
        meta = {"docs": self.docs, "hosts": len(self.hostdocs), "hosts_with_furniture": len(host_furn),
                "furniture_blocks": sum(len(s) for s in host_furn.values()), "cross_site_blocks": len(cross), **meta}
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out + ".tmp", "wb") as f:
            pickle.dump({"host_furniture": host_furn, "cross_site": cross, "meta": meta}, f)
        os.replace(out + ".tmp", out)
        with open(out + ".meta.json", "w") as f:
            json.dump(meta, f, indent=1)
        return meta


def per_doc(line):
    if '"kind": "reference"' not in line[:200]:
        return None
    x = json.loads(line)
    return x["host"] or "", doc_keys(x["text"])


def main(ev, out):
    t0 = time.time()
    tally = Tally()
    proc = subprocess.Popen(["pigz", "-dc", os.path.join(ev, "docs.jsonl.gz")], stdout=subprocess.PIPE)
    pool = mp.Pool(max(1, mp.cpu_count() - 2), initializer=signal.signal, initargs=(signal.SIGINT, signal.SIG_IGN))
    try:
        for r in pool.imap(per_doc, io.TextIOWrapper(proc.stdout, encoding="utf-8"), chunksize=64):
            if r is not None:
                tally.add(*r)
                if tally.docs % 50000 == 0:
                    print(f"{tally.docs} docs {time.time()-t0:.0f}s", flush=True)
        pool.close(); pool.join()
    finally:
        pool.terminate(); pool.join(); proc.kill(); proc.wait()
    with open(os.path.abspath(__file__), "rb") as f:
        own = hashlib.sha256(f.read()).hexdigest()
    print(json.dumps(tally.write(out, {"seconds": round(time.time() - t0), "script_sha256": own})))


if __name__ == "__main__":
    main(*sys.argv[1:3])
