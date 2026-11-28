"""Stage B (rev 10, 2026-10-08: shared reference text goes to every CVE it covers with a shared-but-attributed marker (header line in the text): (a) odd CVE-id forms (unicode dashes, space/underscore separators) canonicalized before matching; (b) pages that name no CVE id but are attached to several CVEs -> method shared_attributed, whole page with "[Shared reference: ...]" header (was skipped as unattributable); (c) when a CVE's own text would be empty: table_row (column headers + its row + up to 2 context blocks above the header, context marked shared) or, failing that, shared_attributed page summary (non-CVE blocks, marked shared). Outputs default to the rev10 paths.) (rev 5: Microsoft CVRF sections folded in; rev 4: mention blocks ranked by text content - own-text block, shared description of <= 3 CVEs, bare id line, long list; rev 3: list-only mentions labeled shared; forward windows stop at named boilerplate headings, backward (footer) windows at the entry title): per-CVE sections from the parsed reference blocks (refs-parsed-20260927.jsonl.gz). Fast; rerun whenever rules change.
Per document:
 1. Host boilerplate: a block whose normalized text appears in >= max(5, 10%) of that host's documents (hosts with >= 20 documents) is dropped.
 2. CVSS scrub: vectors, scores and 'CVSS ...' phrases removed (same rules as strip_cvss.py + score phrases); blocks left empty, or made only of
    CVSS metric words / numbers / Yes-No (score-table cells such as Oracle's risk matrix) are dropped and counted as leak cells.
 3. Attribution for each CVE attached to the URL by NVD:
    - page mentions no CVE id, or only this CVE          -> 'single': whole cleaned page is the section
    - page mentions no CVE id and several CVEs attached    -> 'unattributable' (skipped)
    - page mentions other CVE ids                          -> 'multi': start at blocks that mention only this CVE (else blocks listing it),
        header style: that block + following blocks up to the next CVE-mentioning block (a run of adjacent CVE-only blocks is skipped over);
        footer style (entry text precedes its CVE line, e.g. Apple): preceding blocks back to the previous CVE block.
        Style per page: footer when blocks starting 'Description:' are more often directly before a CVE block than directly after one.
    - target not mentioned on a multi-CVE page             -> 'not_found' (skipped)
 Section caps: single 8000 chars, multi 6000 chars.
Output: SEC_OUT {cve, stage, host, url, method, style, text, n_page_cves}, SEC_SKIP (one row per (document, CVE) without a section, with
the reason), SEC_SUMMARY (default <SEC_OUT folder>/sections.summary.json).
rev 10s (2026-10-24, speed; output must decompress to exactly rev 10 cd66fb3c's): (1) each CVSS scrub rule runs only
when the text it needs is present -- a whitespace-free literal ("cvss" case-insensitively, "CVSS:", "AV:", "base" + "score") or, for
the bare-vector rule, its necessary prefix regex on the current text; text holding a character for which lower-casing or re.IGNORECASE
folding could reach an ASCII letter, digit or underscore runs every rule as before; (2) whitespace runs collapsed with str.split /
" ".join (re's whitespace class and str.isspace are checked equal on every code point at start-up); (3) pass 1 workers return per-chunk host
counts instead of per-document key sets (same totals); (4) files read and written through pigz (gzpipe.py; level 3 as before).
Input SEC_IN is the
parse-merge line store (harness/refs/linestore.py); each worker reads one row group. Pass 1 (host boilerplate counts) runs unordered;
pass 2 runs in row order, so the output order equals the store's. The CVSS scrub rules and their gates are harness/refs/cvss_scrub.py.
Environment: SEC_IN, SEC_OUT, SEC_SKIP (required), SEC_SUMMARY, SEC_WORKERS (default all cores but 2).
Usage: SEC_IN=DIR SEC_OUT=FILE.jsonl.zst SEC_SKIP=FILE.jsonl.gz python harness/refs/refs_sections.py
Ctrl+C stops it (pools are terminated on the way out)."""
import collections, glob, gzip, hashlib, json, multiprocessing as mp, os, re, sys, time

from harness.refs import cvss_scrub, gzpipe, linestore
from analysis.paths import DATA  # NVDORACLE_DATA, else <repo>/data

D = DATA + "/derived"
REFC_FILE = D + "/nvd-ref-cves-20260926.jsonl.gz"        # rev 6: every CVE that cites a URL in NVD
MSRC_FILE = D + "/msrc-sections-20260927.jsonl.gz"        # rev 5: Microsoft CVRF sections, folded in
BULK_GLOB = D + "/bulk-sections-*-20260927.jsonl.gz"      # rev 7: bulk-download sections, folded in
boiler, REFC = {}, {}                                     # set by main() before pass 2's pool forks
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
# rev 10: odd CVE-id forms -> canonical CVE-YYYY-NNNN before matching
ODDCVE = re.compile(r"CVE[\u2010\u2011\u2012\u2013\u2014\u2212\u00ad _](\d{4})[\u2010\u2011\u2012\u2013\u2014\u2212\u00ad _-](\d{4,7})|CVE-(\d{4})[\u2010\u2011\u2012\u2013\u2014\u2212\u00ad _](\d{4,7})", re.I)
def canon(b): return ODDCVE.sub(lambda m: "CVE-%s-%s" % ((m.group(1) or m.group(3)), (m.group(2) or m.group(4))), b)
SH_PAGE = "[Shared reference: this page covers %d CVEs and does not separate them]"
SH_LIST = "[Shared reference: this page lists %d CVEs together; the text below is common to all of them]"
SH_CTX = "[Shared context: applies to %d CVEs in this table]"
HDR = re.compile(r"^(?:cves?|cve ids?|cve-ids?|cve numbers?|cve identifiers?|cve references?)$", re.I)
HEADLIKE = re.compile(r"^[A-Za-z][A-Za-z ,/&()-]{2,39}$")
def table_row(blocks, is_cve, furn, i):
    """rev 10: CVE i sits in a table row: header row = a block named like CVE / CVE ID within 200 blocks above, followed only by short
    non-CVE blocks up to the first CVE row. Returns (text, body_chars) or None."""
    for h in range(i - 1, max(-1, i - 200), -1):
        if not HDR.match(blocks[h].strip()): continue
        cols, k = [blocks[h]], h + 1
        while k < len(blocks) and not is_cve[k] and len(blocks[k]) <= 40 and len(cols) < 10: cols.append(blocks[k]); k += 1
        if k >= len(blocks) or not is_cve[k] or len(cols) < 2 or k > i: return None
        cells, j = [], i + 1
        while j < len(blocks) and not is_cve[j] and len(cells) < len(cols) - 1 and len(blocks[j]) <= 200: cells.append(blocks[j]); j += 1
        # context above the header: long paragraphs or heading-like short blocks (component names, kept even when repeated site-wide);
        # stop at the first block that looks like a table cell of the previous row
        ctx, c0 = [], h - 1
        while c0 >= 0 and len(ctx) < 2 and not is_cve[c0]:
            bb = blocks[c0]
            if len(bb) >= 40 or HEADLIKE.match(bb): ctx.insert(0, bb)
            else: break
            c0 -= 1
        n_rows, m = 0, k
        while m < len(blocks) and not HDR.match(blocks[m].strip()):
            n_rows += is_cve[m]; m += 1
        row = "Row: " + blocks[i] + ((" | " + " | ".join(cells)) if cells else "")
        parts = ([(SH_CTX % max(n_rows, 1)) + " " + " ".join(ctx)] if ctx else []) + ["Table columns: " + " | ".join(cols), row]
        body = len(CVE.sub("", " ".join(ctx + cells)).strip())
        return "\n".join(parts)[:6000], body
    return None
def page_summary(blocks, is_cve, furn):
    """rev 10: the page's common text: blocks that carry no CVE id and are not host furniture."""
    return " \n".join(b for b, c, f in zip(blocks, is_cve, furn) if not c and not f)
FOLD = {chr(c) for c in range(128, 0x110000) if re.match(r"(?i)[a-z0-9_]", chr(c)) or len(chr(c).lower()) != 1 or chr(c).lower().isascii()}
assert all((re.match(r"\s", chr(c)) is not None) == chr(c).isspace() for c in range(0x110000)), "re \\s differs from str.isspace"
def scrub_rules(s):
    """(text, any rule fired): cvss_scrub.RULES applied in order, each skipped when its gate fails (rev 10s)"""
    low = s.lower() if (s.isascii() or not FOLD.intersection(s)) else None; hit = False
    for rx, (kind, g) in zip(cvss_scrub.RULES, cvss_scrub.GATES):
        if low is not None:
            if kind == "ci":
                if not all(x in low for x in g): continue
            elif kind == "cs":
                if g not in s: continue
            elif not g.search(s): continue
        s, k = rx.subn(" ", s); hit |= bool(k)
    return s, hit
def fold_scrub(t):  # folded-in sources: same patterns, whitespace left as the adapter wrote it
    return scrub_rules(t)[0]  # rev 10s: gated
_TOK = r"(?:network|adjacent network|adjacent|local|physical|low|high|none|required|un-?changed|changed|critical|medium|moderate|yes|no|n/a|\d{1,2}(?:\.\d)?|[-/|:()]+)"
CELL = re.compile(r"^" + _TOK + r"(?:\s+" + _TOK + r")*$", re.I)  # linear: tokens separated by required whitespace; applied to blocks <= 120 chars only
HEADING = re.compile(r"^[^.;,:!?]{1,40}$")  # short, no sentence/field punctuation: a heading or component name
STOP_HEADINGS = {"solution", "affected products", "fixes", "references", "acknowledgements", "acknowledgments", "revision history", "updated packages",
                 "package list", "further information", "additional information", "contact", "feedback", "related resources", "downloads", "cves", "bugs fixed"}
def is_heading(b): return bool(HEADING.match(b)) and not CVE.search(b)
def norm(b): return hashlib.md5(re.sub(r"\d+", "#", b.lower()).encode()).hexdigest()[:16]
def _p1(l):
    r = json.loads(l)
    if "error" in r: return None
    return r["host"], {norm(b): len(b) < 80 for b in r["blocks"]}
def _p1_chunk(lines):  # rev 10s: the same per-document logic, summed over a chunk in the worker
    hd = collections.Counter(); fq = collections.defaultdict(collections.Counter); sh = collections.defaultdict(set)
    for l in lines:
        x = _p1(l)
        if x is None: continue
        hh, ks = x; hd[hh] += 1; fq[hh].update(ks.keys())
        for k, v in ks.items():
            if v: sh[hh].add(k)
    return len(lines), hd, dict(fq), dict(sh)


def _p1_group(job):
    """one row group of the line store, read by the worker"""
    return _p1_chunk(linestore.read_group(*job)[1])


def _doc_group(job):
    return [_doc(l) for l in linestore.read_group(*job)[1]]


def _fold(l):
    m = json.loads(l)
    return m["source"], json.dumps({"cve": m["cve"], "stage": m["source"], "host": m["source"], "url": m["doc"], "method": "single", "style": "header",
                                   "n_page_cves": 1, "hit": "single", "text": fold_scrub(m["text"])}) + "\n"
def _doc(l):
    """One parsed document -> (section json lines, skip json lines, counters). Same logic as the single-core loop."""
    outs, skips = [], []; stat = collections.defaultdict(collections.Counter)
    class _O:
        @staticmethod
        def write(x): outs.append(x)
    o = _O()
    def skip(r, c, why): skips.append(json.dumps({"cve": c, "url": r["url"], "stage": r["stage"], "host": r.get("host"), "reason": why}) + "\n")
    r = json.loads(l)
    if "error" in r:
        stat["_all"]["parse_error"] += 1
        for c in r.get("cves", []): skip(r, c.upper(), "parse_error")
        return outs, skips, stat
    h = r["host"]; bp = boiler.get(h, set()); st = stat[h]; st["docs"] += 1
    blocks, furn = [], []
    for b in r["blocks"]:
        b = canon(b); s, hit = scrub_rules(b)  # rev 10s: gated rules
        s = " ".join(s.split()).strip(" .;,:")  # rev 10s: same as re.sub(r"\s+", " ", s).strip(" .;,:")
        if hit: st["cvss_scrubbed_blocks"] += 1
        if not s: continue
        if len(s) <= 120 and CELL.match(s): st["leak_cells"] += 1; continue
        blocks.append(s); furn.append(bool(bp) and norm(b) in bp)
    ids = [set(c.upper() for c in CVE.findall(b)) for b in blocks]
    page = set().union(*ids) if ids else set()
    is_cve = [bool(s) for s in ids]
    def only_ids(i): return is_cve[i] and len(CVE.sub("", blocks[i]).strip(" :,-;()")) < 60
    style = "header"
    if len(page) > 1:
        before = sum(1 for i, b in enumerate(blocks[:-1]) if b.startswith("Description:") and is_cve[i + 1])
        after = sum(1 for i, b in enumerate(blocks[1:], 1) if b.startswith("Description:") and is_cve[i - 1])
        if before > after: style = "footer"
    dedicated, listed = collections.defaultdict(list), collections.defaultdict(list)
    for i, s_ in enumerate(ids):
        for x in s_: (dedicated if len(s_) == 1 else listed)[x].append(i)
    cves = sorted(set(c.upper() for c in r["cves"]) | set(REFC.get(r["url"], ())))
    for c in cves:
        if not page or page == {c}:
            kept = [b for b, f in zip(blocks, furn) if not f]; st["furniture_blocks_dropped"] += len(blocks) - len(kept)
            if not page and len(cves) > 1:  # rev 10: shared_attributed instead of skipping as unattributable
                body = " \n".join(kept)[:8000]
                if len(body.strip()) < 40: st["empty_section"] += 1; skip(r, c, "empty_section"); continue
                text, method, hit_kind = (SH_PAGE % len(cves)) + "\n" + body, "shared_attributed", "unattributed_page"
                st["sections_" + method] += 1
                o.write(json.dumps({"cve": c, "stage": r["stage"], "host": h, "url": r["url"], "method": method, "style": style, "n_page_cves": len(cves),
                                    "hit": hit_kind, "text": text}) + "\n")
                continue
            text, method = " \n".join(kept)[:8000], "single"; hit_kind = "single"
        else:
            # rank the blocks that mention c (rev 4): text beyond the ids first, then bare id lines, then long lists
            cand = dedicated.get(c, []) + listed.get(c, [])
            def content(i): return len(CVE.sub("", blocks[i]).strip(" :,-;().")) >= 40
            tiers = [("dedicated_content", [i for i in cand if len(ids[i]) == 1 and content(i)]),
                     ("listed_content", [i for i in cand if 1 < len(ids[i]) <= 3 and content(i)]),
                     ("dedicated_bare", [i for i in cand if len(ids[i]) == 1 and not content(i)]),
                     ("listed", [i for i in cand if len(ids[i]) > 1])]
            hit_kind, hits = next(((k, v) for k, v in tiers if v), ("listed", []))
            if not hits: st["not_found"] += 1; skip(r, c, "not_found"); continue
            keep = set()
            for i in hits:
                keep.add(i)
                if style == "footer":
                    j = i - 1
                    while j >= 0 and only_ids(j): keep.add(j); j -= 1
                    while j >= 0 and not is_cve[j] and i - j <= 12:
                        keep.add(j)
                        if is_heading(blocks[j]): break  # entry title reached (e.g. Apple component name)
                        j -= 1
                else:
                    j = i + 1
                    while j < len(blocks) and only_ids(j): j += 1
                    while j < len(blocks) and not is_cve[j] and j - i <= 12:
                        if j > i + 1 and blocks[j].strip().rstrip(":").lower() in STOP_HEADINGS: break  # named boilerplate heading (e.g. Red Hat 'Solution')
                        keep.add(j); j += 1
            text, method = " \n".join(blocks[k] for k in sorted(keep))[:6000], ("shared" if hit_kind == "listed" else "multi")
            # 'shared': the CVE appears only inside a list of several CVEs, so the text describes the batch, not this CVE
            if len(CVE.sub("", text).strip()) < 40:  # rev 10 fallbacks: table row, then the page's common text, both marked shared
                tr = table_row(blocks, is_cve, furn, hits[0])
                if tr and tr[1] >= 20:
                    text, method, hit_kind = tr[0], "table_row", hit_kind + "+table_row"
                else:
                    summ = page_summary(blocks, is_cve, furn)
                    if len(summ.strip()) >= 40:
                        text, method, hit_kind = (SH_LIST % len(page)) + "\n" + summ[:6000], "shared_attributed", hit_kind + "+page_summary"
                if method in ("table_row", "shared_attributed"):
                    st["sections_" + method] += 1
                    o.write(json.dumps({"cve": c, "stage": r["stage"], "host": h, "url": r["url"], "method": method, "style": style, "n_page_cves": len(page),
                                        "hit": hit_kind, "text": text}) + "\n")
                    continue
        if len(CVE.sub("", text).strip()) < 40: st["empty_section"] += 1; skip(r, c, "empty_section"); continue
        st["sections_" + method] += 1
        o.write(json.dumps({"cve": c, "stage": r["stage"], "host": h, "url": r["url"], "method": method, "style": style, "n_page_cves": len(page),
                            "hit": (hit_kind if method != "single" else "single"), "text": text}) + "\n")
    return outs, skips, stat


def main():
    global boiler, REFC
    t0 = time.time()
    IN, OUT, SKIP = (os.environ[k] for k in ("SEC_IN", "SEC_OUT", "SEC_SKIP"))
    SUMMARY = os.environ.get("SEC_SUMMARY", os.path.join(os.path.dirname(os.path.abspath(OUT)), "sections.summary.json"))
    WORKERS = int(os.environ.get("SEC_WORKERS", max(1, (os.cpu_count() or 4) - 2)))
    JOBS = [(p_, g_) for p_, g_, *_ in linestore.groups(IN)]
    # pass 1: host boilerplate frequencies
    hostdocs = collections.Counter(); freq = collections.defaultdict(collections.Counter); short = collections.defaultdict(dict)
    with mp.Pool(WORKERS) as pool:
        n1 = 0; _next = 25000
        for k_, hd, fq, sh in pool.imap_unordered(_p1_group, JOBS):
            n1 += k_; hostdocs.update(hd)
            for hh, c in fq.items(): freq[hh].update(c)
            for hh, s_ in sh.items():
                d_ = short[hh]
                for k in s_: d_[k] = True
            if n1 >= _next: print("pass1 %d docs  %.0f/s  %d s" % (n1, n1 / (time.time() - t0), time.time() - t0), flush=True); _next += 25000
    # boilerplate (revised): page furniture only. A block is furniture when it is short (< 80 chars) and on >= 30% of the host's documents,
    # or any length and on >= 80% (site-wide footers/FAQs). Template sentences that carry facts (e.g. ZDI's user-interaction sentence) are long and kept.
    boiler = {h: ({k for k, c in freq[h].items() if c >= max(5, 0.30 * hostdocs[h]) and short[h].get(k)} | {k for k, c in freq[h].items() if c >= max(5, 0.80 * hostdocs[h])}) for h in hostdocs if hostdocs[h] >= 20}
    freq = None
    print("pass1", sum(hostdocs.values()), "docs", len(hostdocs), "hosts", round(time.time() - t0), "s", flush=True)
    stat = collections.defaultdict(collections.Counter)
    with gzip.open(REFC_FILE, "rt") as f:
        for l in f:
            x = json.loads(l); REFC[x["url"]] = x["cves"]
    with gzpipe.open_write(OUT + ".tmp", level=3) as o, gzpipe.open_write(SKIP + ".tmp", level=3) as sk:
        with mp.Pool(WORKERS) as pool:
            t2 = time.time()
            for n2, (outs, skips, st_) in enumerate((x for res_ in pool.imap(_doc_group, JOBS) for x in res_), 1):
                if n2 % 25000 == 0: print("pass2 %d docs  %.0f/s  %d s" % (n2, n2 / (time.time() - t2), time.time() - t0), flush=True)
                for x in outs: o.write(x)
                for x in skips: sk.write(x)
                for hh, cnt in st_.items(): stat[hh].update(cnt)
        if os.path.exists(MSRC_FILE):
            with gzip.open(MSRC_FILE, "rt") as f:
                for l in f:
                    m = json.loads(l); stat["msrc"]["sections_single"] += 1
                    o.write(json.dumps({"cve": m["cve"], "stage": "msrc", "host": "msrc", "url": m["doc"], "method": "single", "style": "header", "n_page_cves": 1, "hit": "single", "text": fold_scrub(m["text"])}) + "\n")
        with mp.Pool(WORKERS) as pool:  # rev 10: fold-in scrub on the pool (ordered imap: output identical to the single-core fold-in)
            for BF in sorted(glob.glob(BULK_GLOB)):
                print("fold-in", os.path.basename(BF), "%d s" % (time.time() - t0), flush=True)
                with gzip.open(BF, "rt") as f:
                    for src_, line in pool.imap(_fold, f, chunksize=512):
                        stat[src_]["sections_single"] += 1; o.write(line)
    os.replace(OUT + ".tmp", OUT); os.replace(SKIP + ".tmp", SKIP)
    tot = collections.Counter()
    for h, s in stat.items(): tot.update(s)
    summ = {"totals": dict(tot), "hosts_with_boilerplate_model": len(boiler), "by_host_top": sorted(((h, dict(s)) for h, s in stat.items() if h != "_all"), key=lambda kv: -kv[1].get("docs", 0))[:40], "secs": round(time.time() - t0)}
    with open(SUMMARY, "w") as f:
        json.dump(summ, f, indent=1)
    print(json.dumps(summ["totals"]), round(time.time() - t0), "s")


if __name__ == "__main__":
    main()
