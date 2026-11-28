"""[rev 4, 2026-10-09: web shells and page junk do not go into training. A section is dropped as shell_page when its cleaned text names no CVE id, carries no vulnerability vocabulary (VULN), and one of its first 12 lines is a shell/interstitial line (Loading..., Please hold, Validating human interface, enable JavaScript, Sorry to interrupt, CSS Error, Just a moment, checking your browser, Access denied, Sign in, Skip to (main) content, Manage preferences, cookie consent). Measured before adoption on the 2026-10-09 rebuild: 1,052 sections, 564 labeled CVEs touched; sampled hits were marketing pages, sign-in boxes, CSS-error pages, bot blocks (Fedora lists Anubis, Mozilla Bugzilla access denied). Short text without vulnerability words is NOT dropped (it is mostly real commit messages).] [rev 3, 2026-10-09: repeated (shared_page) text is no longer deleted when it carries vulnerability vocabulary -- it is kept and flagged; only repeated text without vulnerability vocabulary (or on a site-root URL) is dropped. Sections of any builder method whose identical original text occurs for >= SHARED distinct CVEs are kept with a first line "[Shared text: same wording in N CVEs]" when the cleaned text matches VULN and the URL is not a site root; otherwise dropped as shared_page (builder-marked shared_attributed / table_row: shared_nonvuln, as in rev 2).] [rev 2, 2026-10-08: cleaning drops only text without vulnerability information. Sections the rev10 builder marks shared_attributed or table_row are exempt from the shared_page drop unless the URL is a site root or the text has no vulnerability vocabulary (VULN); those are dropped as shared_nonvuln.] Clean the reference sections the harness feeds, then extend the section token cache and recompute near-duplicates.

Input : SECTIONS (default $NVDORACLE_DATA/derived/refs-sections-20260927.jsonl.gz); never modified.
Output: <OUT_PREFIX>.jsonl.gz            same fields as the input, cleaned "text", plus "clean" (kept|stripped|rewritten);
                                         dropped sections are not written
        <OUT_PREFIX>.dropped.jsonl.gz    {cve, stage, url, reason, chars} per dropped section
        <OUT_PREFIX>-dups.jsonl.gz       near-duplicates of the cleaned file (dedup_sections.py algorithm, sha fc46c333...)
        <OUT_PREFIX>.summary.json        counts, rule hits, token totals before/after by split
Token cache: new cleaned texts are appended to CACHE exactly as tok_cache.py (sha 3736f452...) does it (same tokenizer file,
append-only, keyed by sha1(text)); existing entries are untouched, so earlier runs still resolve.
Rules (line level, applied to every section):
  ui       GitHub / page-UI lines (exact list + patterns such as "Fork 12", "Star 5.3k", "30 lines (20 loc) · 783 Bytes",
           bare code-view line numbers, PGP stubs, "CVE description copyright ©")
  explain  CVSS explainer lines ("Attack vector: More severe ...", "This score calculates overall ...")
  cookie   lines mentioning cookies together with consent/accept/policy/preferences
  boiler   lines of >= 80 chars that occur in >= BOILER_CVES distinct CVEs (disclaimers, list footers), except lines starting
           Weakness:, Impact:, Statement:, CVE description:, In the Linux kernel
Section level: cvelist record -> description removed, Weakness/Affected lines kept unless n/a;
  drop if identical original text occurs for >= SHARED distinct CVEs (shared_page), or if < MIN_CHARS remain (empty_after_clean).
Usage: python harness/refs/clean_sections.py OUT_PREFIX [--dry --common-lines JSON] [--sections P] [--cache DIR]
  --dry: rule pass only; prints which of the most repeated lines (--common-lines: [[count, line], ...]) are stripped/kept and the
  summary, writes nothing else.
Interruptible (Ctrl+C terminates the pools).
r4s (2026-10-24, speed; every output must decompress to exactly rev 4 57496507's): the per-section decision (shared /
empty / shell-page, the shared-text flag) and the sha1 keys are computed in the pass-2 workers, which return the finished output line;
the token-total tables are built from what pass 2 already saw instead of re-reading both files; the near-duplicate check runs per CVE on
forked workers with each section's shingles as the exact 5-token windows (numpy) instead of their md5 prefixes (the same sets unless two
different windows share an 8-byte md5 prefix); gzip files are read and written through pigz (gzpipe.py; level 9 as before).
--dry takes the repeated-lines file as an argument.
"""
import argparse, collections, gzip, hashlib, json, multiprocessing as mp, os, re, signal, sys, time
import numpy as np

from harness.refs import gzpipe
from analysis.paths import DATA  # NVDORACLE_DATA, else <repo>/data


def parse_args():
    ap = argparse.ArgumentParser(); ap.add_argument("out"); ap.add_argument("--dry", action="store_true")
    ap.add_argument("--common-lines", help="--dry: JSON list of [count, line], the most repeated lines")
    ap.add_argument("--sections", default=DATA + "/derived/refs-sections-20260927.jsonl.gz")
    ap.add_argument("--cache", default=DATA + "/tokcache/sections-modernbert-large")
    ap.add_argument("--labels", default=DATA + "/derived/labels-clean-scrubbed-20260927.jsonl.gz")
    ap.add_argument("--split", default=DATA + "/derived/split-era-20260927.json")
    a = ap.parse_args()
    if a.dry and not a.common_lines:
        ap.error("--dry needs --common-lines")
    return a


TOK = os.path.join(os.environ.get("HF_HOME") or os.path.expanduser("~/.cache/huggingface"),  # the ModernBERT-large snapshot
                   "hub/models--answerdotai--ModernBERT-large/snapshots/45bb4654a4d5aaff24dd11d4781fa46d39bf8c13/tokenizer.json")
SHARED, BOILER_CVES, BOILER_LEN, MIN_CHARS = 20, 500, 80, 40
VULN = re.compile(r"vulnerab|exploit|attacker|overflow|injection|bypass|denial[- ]of[- ]service|execut|disclos|escalat|privilege|crash|corrupt|xss|cross[- ]site|csrf|traversal|authenticat|sanitiz|malicious|security (?:fix|update|issue|advisory|bulletin)|patch", re.I)
def root_url(u):
    import urllib.parse as up
    p = up.urlparse(u or ""); return (p.path or "/").rstrip("/") in ("", "/index.html", "/index.php", "/home")
UI_EXACT = {"Skip to content", "Dismiss alert", "Public", "Private", "Notifications You must be signed in to change notification settings",
    "Expand file tree", "Copy path", "More file actions", "Latest commit", "History", "File metadata and controls", "Raw", "Copy raw file",
    "Download raw file", "Edit and raw actions", "Presentation", "Loading", "You can’t perform that action at this time",
    "You can't perform that action at this time", "Uh oh!", "There was an error while loading. Please reload this page",
    "Sorry, something went wrong", "Filter", "No results found", "View all tags", "Choose a tag to compare", "Verified",
    "Learn about vigilant mode", "Folders and files", "Last commit message", "Last commit date", "Open symbols panel",
    "Open more actions menu", "Branches Tags", "Repository files navigation", "Activity", "Go to file", "Code", "Issues",
    "Pull requests", "Actions", "Projects", "Security", "Insights", "Wiki", "Sign in", "Sign up", "Navigation Menu",
    "Toggle navigation", "Search or jump to...", "Provide feedback", "Saved searches", "Cancel", "Submit feedback",
    "Use saved searches to filter your results more quickly", "Search code, repositories, users, issues, pull requests...",
    "Back to the list", "Back to the thread", "Reply to", "Reply", "Info alert: Important note", "Outline", "·", "Copy",
    "Copied!", "Share", "Print", "Top", "Back to top", "Toggle", "Menu", "Close", "Open in app", "Blame", "Preview", "Permalink",
    "Watchers", "Stars", "Forks", "Releases", "Readme", "Report repository", "Directory actions", "More options", "parent directory",
    "released this", "Attachment: signature.asc", "Description: PGP signature", "Have additional questions?", "Talk to a member of the team ›",
    "Packages", "Contributors", "About"}
UI_RX = re.compile(r"^(?:Fork|Star|Watch)\s+[\d.,]+k?$|^\d+ lines? \(\d+ loc\) · [\d.,]+ (?:Bytes|KB|MB)$|^[\d.,]+ (?:Bytes|KB|MB)$"
    r"|^You signed in with another tab or window|^This commit was signed with the committer|^GPG key ID:|^Assets \d+$"
    r"|^\d+ (?:person|people) reacted$|^Are you an LLM\?|^\d+ commits? to \S+ since this release$|^Sorry, we had to truncate|^\d{1,5}$|^CVE description copyright ©", re.I)
EXPLAIN_RX = re.compile(r"^(?:Attack vector|Attack complexity|Privileges required|User interaction|Scope|Confidentiality|Integrity|Availability): More severe"
    r"|^This score calculates overall vulnerability severity", re.I)
COOKIE, COOKIE2 = re.compile(r"cookie", re.I), re.compile(r"consent|accept|polic|preferences", re.I)
SHELL_LINE = re.compile(r"^(loading\.{0,3}|please hold.*|validating human.*|.*enable javascript.*|.*javascript is (disabled|required).*|.*sorry to interrupt.*|"
                        r"css error|just a moment.*|.*checking your browser.*|access denied.*|sign[- ]?in.*|skip to (main )?content|manage preferences|.*cookie consent.*)$", re.I)  # rev 4
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)  # rev 4
def shell_page(t):  # rev 4: page chrome / interstitial with no CVE and no vulnerability content
    if VULN.search(t) or CVE_ID.search(t): return False
    lines = [x.strip() for x in t.split("\n") if x.strip()]
    return any(SHELL_LINE.match(x) for x in lines[:12])
KEEP_PREFIX = ("Weakness:", "Impact:", "Statement:", "CVE description:", "In the Linux kernel", "[Shared reference:", "[Shared context:", "Table columns:", "Row:", "[Shared text:")  # section-builder markers kept
BOILER = set()
def _init(boiler):
    global BOILER; BOILER = boiler; signal.signal(signal.SIGINT, signal.SIG_IGN)
def rule(s):
    if s in UI_EXACT or UI_RX.search(s): return "ui"
    if EXPLAIN_RX.search(s): return "explain"
    if COOKIE.search(s) and COOKIE2.search(s): return "cookie"
    if s in BOILER: return "boiler"
    return None
def clean_cvelist(t):
    out = []
    for ln in t.split("\n")[1:]:
        s = ln.strip()
        if s.startswith("Weakness:") and s != "Weakness: n/a": out.append(s)
        elif s.startswith("Affected:") and re.sub(r"n/a|\(affected\)|[:\s]", "", s[9:]): out.append(s)
    return "\n".join(out)
def _clean(line):
    r = json.loads(line); t = r["text"]; hits = collections.Counter()
    if r["stage"] == "cvelist":
        new = clean_cvelist(t); hits["cvelist_desc_removed"] += 1
    else:
        keep = []
        for ln in t.split("\n"):
            s = ln.strip()
            if not s: continue
            k = rule(s)
            if k: hits[k] += 1
            else: keep.append(ln)
        new = "\n".join(keep)
    return r, new, dict(hits)
def lines_of(line):
    r = json.loads(line)
    if r["stage"] == "cvelist": return None
    return r["cve"], hashlib.sha1(r["text"].encode("utf-8")).hexdigest(), [s for s in {x.strip() for x in r["text"].split("\n")} if len(s) >= BOILER_LEN]
def _pool(n, init=None, args=()):
    return mp.Pool(n, initializer=init or (lambda: signal.signal(signal.SIGINT, signal.SIG_IGN)), initargs=args)
SHARED_K = {}
def _init2(boiler, shared):
    global BOILER, SHARED_K; BOILER = boiler; SHARED_K = shared; signal.signal(signal.SIGINT, signal.SIG_IGN)
def _decide(line):
    """r4s: rev 4's pass-2 body for one input line, run in the worker. Returns (cve, stage, k0, hits, flagged, outcome) where outcome is
    ("drop", reason_key, dropped_record) or ("keep", clean_kind, chars_in, chars_out, out_line, k_new, text). flagged = rev 4's
    shared_kept_flagged increment, which rev 4 made before its empty / shell checks."""
    r, new, hits = _clean(line)
    k0 = hashlib.sha1(r["text"].encode("utf-8")).hexdigest(); reason = None; flagged = False
    if r["stage"] != "cvelist" and k0 in SHARED_K:
        if r.get("method") in ("shared_attributed", "table_row") and VULN.search(new) and not root_url(r.get("url")): reason = None
        elif r.get("method") in ("shared_attributed", "table_row"): reason = "shared_nonvuln"
        elif VULN.search(new) and not root_url(r.get("url")):
            reason = None; new = "[Shared text: same wording in %d CVEs]\n" % SHARED_K[k0] + new; flagged = True
        else: reason = "shared_page"
    if not reason and len(new.strip()) < MIN_CHARS: reason = "empty_after_clean"
    if not reason and r["stage"] != "cvelist" and shell_page(new): reason = "shell_page"
    if reason:
        return r["cve"], r["stage"], k0, hits, flagged, ("drop", (reason, r["stage"] if r["stage"] == "cvelist" else "other"),
                                               {"cve": r["cve"], "stage": r["stage"], "url": r.get("url"), "reason": reason, "chars": len(r["text"])})
    kind = "kept" if new == r["text"] else ("rewritten" if r["stage"] == "cvelist" else "stripped"); cin = len(r["text"])
    r["clean"] = kind; r["text"] = new; kn = hashlib.sha1(new.encode("utf-8")).hexdigest()
    return r["cve"], r["stage"], k0, hits, flagged, ("keep", kind, cin, len(new), json.dumps(r, ensure_ascii=False) + "\n", kn, new)
DD = {}
def _dups_job(items):
    """r4s: rev 4's near-duplicate loop for a batch of CVEs; shingles = exact 5-token windows (step 2), short texts = the whole id run"""
    ids, offs = DD["ids"], DD["offs"]; out = []
    for c, ss in items:
        seen = []; occ = collections.Counter(); res = []
        for k, st, i, n in ss:
            o_ = occ[k]; occ[k] += 1
            if n >= 5:
                a = np.asarray(ids[offs[i]:offs[i] + n]); w = np.lib.stride_tricks.sliding_window_view(a, 5)[0:max(1, n - 4):2]
                sh = ("w", np.unique(np.ascontiguousarray(w).view(np.dtype((np.void, 20))).ravel()))
            else:
                sh = ("s", bytes(np.asarray(ids[offs[i]:offs[i] + n]).tobytes()))
            dup = False
            for x in seen:
                if x[0] != sh[0]: continue   # a whole-run element never equals a 5-window element (r4: bytes vs 8-byte md5 prefix)
                if sh[0] == "s":
                    if x[1] == sh[1]: dup = True; break
                else:
                    inter = len(np.intersect1d(x[1], sh[1], assume_unique=True)); uni = len(x[1]) + len(sh[1]) - inter
                    if inter / max(1, uni) >= 0.8: dup = True; break
            if dup: res.append((k, o_, st)); continue
            seen.append(sh)
        out.append((c, res))
    return out
def main():
    A = parse_args()
    t0 = time.time(); W = int(os.environ.get("CLEAN_WORKERS", max(1, (os.cpu_count() or 4) - 2)))  # rev 2: worker cap from env
    with open(A.split) as f_:
        sp = json.load(f_)["ids"]
    split_of = {c: s for s, ids in sp.items() for c in ids}
    # pass 1: boilerplate lines and shared texts (as rev 4)
    line_cves = collections.defaultdict(set); text_cves = collections.defaultdict(set)
    pool = _pool(W, _init, (set(),))
    try:
        with gzpipe.open_read(A.sections) as fi:
            for x in pool.imap(lines_of, fi, chunksize=512):
                if not x: continue
                c, k, ls = x; text_cves[k].add(c)
                for s in ls:
                    if len(line_cves[s]) < BOILER_CVES and not s.startswith(KEEP_PREFIX): line_cves[s].add(c)
    finally:
        pool.terminate(); pool.join()
    boiler = {s for s, v in line_cves.items() if len(v) >= BOILER_CVES}; del line_cves
    shared = {k: len(v) for k, v in text_cves.items() if len(v) >= SHARED}; del text_cves  # rev 3: keep the CVE count for the flag
    print("pass 1: boiler lines %d, shared texts %d, %ds" % (len(boiler), len(shared), time.time() - t0), flush=True)
    C = A.cache; keys = open(C + "/keys.txt").read().split(); have = {k: i for i, k in enumerate(keys)}
    # pass 2: clean (decisions in the workers), write as we go
    S = collections.Counter(); rules = collections.Counter(); drops = collections.Counter(); dropped = []
    before = []; after = []; new_texts = {}
    os.makedirs(os.path.dirname(os.path.abspath(A.out)), exist_ok=True)
    pool = _pool(W, _init2, (boiler, shared))
    try:
        with gzpipe.open_read(A.sections) as fi, (open(os.devnull, "w") if A.dry else gzpipe.open_write(A.out + ".jsonl.gz.tmp", level=9)) as fo:
            for c, st, k0, hits, flagged, oc in pool.imap(_decide, fi, chunksize=512):
                rules.update(hits); S["sections_in"] += 1; before.append((c, k0, st))
                if flagged: S["shared_kept_flagged"] += 1
                if oc[0] == "drop":
                    drops[oc[1]] += 1; dropped.append(oc[2]); continue
                _, kind, cin, cout, line, kn, text = oc
                S[kind] += 1; S["chars_in_kept"] += cin; S["chars_out"] += cout; fo.write(line); after.append((c, kn, st))
                if kn not in have and kn not in new_texts: new_texts[kn] = text
    finally:
        pool.terminate(); pool.join()
    with open(os.path.abspath(__file__), "rb") as f_:
        own = hashlib.sha256(f_.read()).hexdigest()
    summ = {"input": A.sections, "script_sha256": own,
            "params": {"shared": SHARED, "boiler_cves": BOILER_CVES, "boiler_len": BOILER_LEN, "min_chars": MIN_CHARS},
            "boiler_lines": len(boiler), "shared_texts": len(shared), "counts": dict(S), "line_rule_hits": dict(rules),
            "dropped": {"%s|%s" % k: v for k, v in drops.items()}}
    if A.dry:
        with open(A.common_lines) as f_:
            top = json.load(f_)[:400]
        _init(boiler); st = collections.Counter()
        print("\n== top repeated lines: STRIPPED (rule) / kept")
        for n, s in top:
            k = rule(s) if not s.startswith(KEEP_PREFIX) else None; st[k or "kept"] += 1
            print("%-7s %5d %s" % (k or "kept", n, s[:100]))
        print(json.dumps(summ, indent=1)); print("top-400 tally", dict(st)); return
    os.replace(A.out + ".jsonl.gz.tmp", A.out + ".jsonl.gz")
    with gzpipe.open_write(A.out + ".dropped.jsonl.gz", level=9) as f:
        for d in dropped: f.write(json.dumps(d) + "\n")
    print("pass 2 written: %d sections, %ds" % (len(after), time.time() - t0), flush=True)
    # token cache (append-only, tok_cache.py method): the new texts in first-seen order, as rev 4's dict built from the kept rows
    from tokenizers import Tokenizer
    tok = Tokenizer.from_file(TOK); tok.no_padding(); tok.no_truncation(); lens = list(np.load(C + "/lens.npy"))
    new = list(new_texts.items()); del new_texts
    print("cache: texts %d, new to tokenize %d" % (len({k for _, k, _ in after}), len(new)), flush=True)
    with open(C + "/ids.bin", "ab") as f, open(C + "/keys.txt", "a") as kf:
        for i in range(0, len(new), 20000):
            chunk = new[i:i + 20000]; enc = tok.encode_batch([t for _, t in chunk], add_special_tokens=False)
            for (k, _), e in zip(chunk, enc):
                a = np.asarray(e.ids, dtype=np.uint32); f.write(a.tobytes()); kf.write(k + "\n"); have[k] = len(keys); keys.append(k); lens.append(len(a))
            print(" tokenized %d/%d %ds" % (min(i + 20000, len(new)), len(new), time.time() - t0), flush=True)
    del new
    lens = np.asarray(lens, dtype=np.int64); np.save(C + "/lens.npy", lens); np.save(C + "/offs.npy", np.concatenate([[0], np.cumsum(lens)[:-1]]))
    # near-duplicates of the cleaned file (dedup_sections.py algorithm), CVE batches on forked workers, written in rev 4's order
    offs = np.load(C + "/offs.npy"); ids = np.memmap(C + "/ids.bin", dtype=np.uint32, mode="r")
    per = collections.defaultdict(list)
    for c, k, st in after:
        i = have[k]; per[c].append((k, st, i, int(lens[i])))
    multi = [(c, ss) for c, ss in per.items() if len(ss) >= 2]
    DD.update(ids=ids, offs=offs); B = max(1, len(multi) // (W * 8)); batches = [multi[j:j + B] for j in range(0, len(multi), B)]
    nd = 0; by = collections.Counter(); dd_after = set(); res = {}
    pool = mp.get_context("fork").Pool(W, initializer=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
    try:
        for j, out in enumerate(pool.imap(_dups_job, batches)): res[j] = out
        pool.close(); pool.join()
    finally:
        pool.terminate()
    with gzpipe.open_write(A.out + "-dups.jsonl.gz.tmp", level=9) as o:
        for j in range(len(batches)):
            for c, rr in res[j]:
                for k, o_, st in rr:
                    o.write(json.dumps({"cve": c, "key": k, "occ": o_, "stage": st}) + "\n"); nd += 1; by[st] += 1; dd_after.add((c, k, o_))
    os.replace(A.out + "-dups.jsonl.gz.tmp", A.out + "-dups.jsonl.gz")
    print("near-duplicates %d, %ds" % (nd, time.time() - t0), flush=True)
    # token totals by split, before (original file) and after, for labeled CVEs -- rev 4's tot() over the rows pass 2 saw
    lab = {json.loads(l)["id"] for l in gzpipe.open_read(A.labels)}
    def tot(rows, dd):
        T = collections.Counter(); N = collections.Counter(); oc = collections.Counter(); has = collections.defaultdict(set)
        for c, k, st in rows:
            if c not in lab: continue
            i = have.get(k)
            if i is None: continue
            o_ = oc[(c, k)]; oc[(c, k)] += 1
            if (c, k, o_) in dd: continue
            s = split_of.get(c, "none"); T[s] += int(lens[i]); N[s] += 1
            if st != "cvelist": has[s].add(c)
        return {s: {"sections": N[s], "section_tokens": T[s], "cves_with_noncvelist_section": len(has[s]), "split_cves": len(sp.get(s, []))} for s in T}
    dd_before = set()
    for l in gzpipe.open_read(DATA + "/derived/section-dups-20260927.jsonl.gz"):
        x = json.loads(l); dd_before.add((x["cve"], x["key"], x["occ"]))
    summ["near_duplicates"] = {"n": nd, "by_stage": dict(by.most_common(12))}
    summ["labeled_by_split_before"] = tot(before, dd_before)
    summ["labeled_by_split_after"] = tot(after, dd_after)
    summ["seconds"] = round(time.time() - t0)
    with open(A.out + ".summary.json", "w") as f_:
        json.dump(summ, f_, indent=1)
    print(json.dumps(summ, indent=1))
if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt: sys.exit(130)
