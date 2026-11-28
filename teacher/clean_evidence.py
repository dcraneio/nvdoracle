"""Cleaned, attributed, masked teacher/student view (2026-10-11). Runs on datahost.

Decisions 2026-10-11: clean the packets for (1) attribution, (2) avoidable length, (3) unusable references,
(4) incomplete masking; reuse the rev10 section builder and rev4 cleaner logic as tools, minus the builder's CVSS scrub,
its token steps and its section caps; shared pages keep their shared summary; code and diffs trimmed to what a teacher
needs; severity words in CVSS context masked, vendor impact ratings kept.

Per reference document (blocks = the parse layer's blocks, rejoined in the evidence store with blank lines):
  furniture   block is host furniture or a cross-site boilerplate block (teacher/boiler_model.py)
  ui/explain/cookie   rev4 cleaner block rules (cookie: blocks of <= 300 characters only)
  package     block made of package file names, or an architecture header in a package list
  checksum    block that is mostly 32-128 hex-digit strings (SHA/MD5 lines)
  code        on code views and commits: code-looking blocks with no CVE id and no vulnerability vocabulary; after
              attribution, sections over 5,000 characters on code views/commits/changesets are split into files and diff
              hunks (trim_hunks: asset files dropped; hunks kept when they name the CVE, carry its description terms or
              change security-relevant code) -- code_hunk_no_signal
  file view   on source-file views (blob/browser/raw): only blocks with a CVE id or vulnerability vocabulary, plus one
              block either side, are kept
Attribution per CVE attached to the document (its fetch CVEs plus every CVE whose NVD record cites the URL): rev10 builder
logic without caps (a page naming other CVEs but not this one is skipped, as rev10 did) -- single (page about this CVE only), multi (this CVE's own blocks), shared (the CVE only appears in a
list), table_row, shared_attributed (page summary, marked shared).
Lists (2026-10-11, after review of the Bluetooth/PowerPC/Exment packets): sections over 20,000 characters from
changelogs, release notes, release lists, programs and paper lists (by URL) or with >= 20 commit entries keep only the lines
naming the CVE, carrying a version/identifier term of its description or two of its description terms, with 3 lines before and 15 after (no such line -> unusable).
Unseparated pages (after the review of CVE-2023-42870): when this CVE is named on a multi-CVE page but its entry cannot be
separated, the page is kept with every CVE id in place and marked so, never reduced to anonymous "common" text; a run of
"CVE-x: researcher" credit lines (Apple) counts as one anchor for the entry above it.
Write-ups (2026-10-11, after review of CVE-2021-25356): on pages naming <= 20 CVEs, blocks headed by this CVE's
table-row terms (the short cells after its id) or by >= 2 distinctive terms of its description are added, up to the next
block that carries another CVE's row terms or id (at most 80 blocks).
Unusable: redirected pages (no CVE named, URL advisory id absent from the text; after review of set 3), shell pages (rev4), sections with < 40 characters of text besides CVE ids, documents tagged non-evidence, pages
whose CVE ids sit only in removed furniture, binary/garbled text (> 5% replacement or control characters), and (after
review of CVE-2005-2103) site-root pages and pages naming no CVE but cited for several CVEs that neither name this
CVE nor share 2 distinctive description terms (1 term, URL included, when cited for <= 10 CVEs) -- no_target_signal,
logged with the first 300 characters. Distinctive terms include version numbers.
Bulk per-CVE sources: the same block rules line by line; the CVE record keeps only Weakness/Affected lines (rev4 rule;
its description is the NVD description). Identical section texts inside a packet are kept once.
Masking: teacher/mask_vectors.py on every section text after cleaning (in the workers) and on the description.
No length budget is applied here.
Performance (production rewrite 2026-10-12; output identical to cleaner 313adb28, pinned at versions/, on all 909,792
sections of the full corpus -- store/compare_clean.py): each block is normalized, lower-cased and scanned for CVE ids once
(_page_blocks); block rules run their regexes only when a character count says they can fire (_block_rule_page);
attribution lookups are shared across a page's CVEs (_Page, _attribute); diff hunks are split with str.find and checked
once per text, not once per CVE (_split_hunks, _hunks); furniture hashes are cached per worker. Equivalences relied on
(regex \\s = str.isspace, \\d = str.isdecimal, \\w = str.isalnum or "_") hold on every Unicode code point. Full corpus clean
step: 136 s / 4,334 CPU-s on 46 workers, from 234 s / 8,942 CPU-s. Pass 2 (2026-10-12): vulnerability-wording and CVE
checks on long texts through exact RE2 equivalents (fastre.py), control-character count with str.count; identical to
cleaner 2350dae6 on the full corpus; 134 s / 3,424 CPU-s.

  python3 clean_evidence.py --evidence DIR --boiler PKL --nvd PAGES --out DIR [--cves FILE]
"""
import argparse, collections, glob, gzip, hashlib, io, json, multiprocessing as mp, os, pickle, re, signal, subprocess, sys, time

from teacher import fastre
from teacher import mask_vectors as mv

# ---- reused rules (rev4 cleaner, rev10 builder) ----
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
                        r"css error|just a moment.*|.*checking your browser.*|access denied.*|sign[- ]?in.*|skip to (main )?content|manage preferences|.*cookie consent.*)$", re.I)
VULN = re.compile(r"vulnerab|exploit|attacker|overflow|injection|bypass|denial[- ]of[- ]service|execut|disclos|escalat|privilege|crash|corrupt|xss|cross[- ]site|csrf|traversal|authenticat|sanitiz|malicious|security (?:fix|update|issue|advisory|bulletin)|patch", re.I)
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
VULN_IN = fastre.Search(VULN)  # bool(VULN.search(t)), exact RE2 on long texts
CVE_IN = fastre.Search(CVE)
ODDCVE = re.compile(r"CVE[‐‑‒–—−­ _](\d{4})[‐‑‒–—−­ _-](\d{4,7})|CVE-(\d{4})[‐‑‒–—−­ _](\d{4,7})", re.I)
HDR = re.compile(r"^(?:cves?|cve ids?|cve-ids?|cve numbers?|cve identifiers?|cve references?)$", re.I)
HEADLIKE = re.compile(r"^[A-Za-z][A-Za-z ,/&()-]{2,39}$")
HEADING = re.compile(r"^[^.;,:!?]{1,40}$")
STOP_HEADINGS = {"solution", "affected products", "fixes", "references", "acknowledgements", "acknowledgments", "revision history", "updated packages",
                 "package list", "further information", "additional information", "contact", "feedback", "related resources", "downloads", "cves", "bugs fixed"}
SH_PAGE = "[Shared reference: this page covers %d CVEs and does not separate them]"
SH_LIST = "[Shared reference: this page lists %d CVEs together; the text below is common to all of them]"
SH_UNSEP = "[Shared reference: this page covers %d CVEs; the cleaner could not separate this CVE's entry, so every CVE identifier is left in place]"
CVE_LEAD = re.compile(r"^\s*CVE-\d{4}-\d{4,7}\b", re.I)
LIST_URL = re.compile(r"changelog|change-log|release[-_ ]?notes?|releasenotes|/releases?\b|whatsnew|what-s-new|/news\b|history|"
                      r"program|accepted|/papers?\b|schedule", re.I)
COMMIT_LINE = re.compile(r"^commit [0-9a-f]{12,40}\b", re.M)
LIST_MIN = 20000
SH_CTX = "[Shared context: applies to %d CVEs in this table]"
# ---- new length rules ----
PKG = re.compile(r"^(?:\S+\.(?:rpm|deb|udeb|ipk|apk|msi|msu|exe|tar\.gz|tar\.xz|tar\.bz2|tgz|zip|jar|war|whl|gem|nupkg|dmg|pkg|txz|cab)\b[\s,]*)+$", re.I)
ARCH = {"x86_64", "x86_64:", "i386", "i386:", "i686", "i686:", "noarch", "noarch:", "aarch64", "aarch64:", "ppc64le", "ppc64le:", "ppc64",
        "ppc64:", "s390x", "s390x:", "srpm", "srpm:", "source:", "source", "sources:", "amd64", "amd64:", "arm64", "arm64:", "armhf",
        "armhf:", "all:", "src:", "sha-256", "sha-256:", "md5", "md5:", "sha1", "sha1:", "sha256", "sha256:"}
HEX = re.compile(r"\b[0-9a-fA-F]{32,128}\b")
CODE_URL = re.compile(r"/blob/|/tree/|raw\.githubusercontent\.com|/-/blob/|/browser/|/changeset|/commit/|/commits?/|a=blob|a=commit|a=commitdiff|"
                      r"/cgit/|gitweb|/diff/|/compare/|\.patch$|\.diff$|/src/|/source/|svn\.|/trac/|/revision", re.I)
FILE_VIEW = re.compile(r"/blob/|raw\.githubusercontent\.com|/-/blob/|/browser/|a=blob|/src/|/source/|/tree/", re.I)
# 2026-10-12 ("Fix it"): raw.githubusercontent.com was written raw\\.githubusercontent\\.com (a literal backslash),
# so raw GitHub file pages never got the file-view filter; 436 documents, 539 sections were affected
CODEISH = re.compile(r"[{};=<>()$\[\]]")


TERM = re.compile(r"[A-Za-z][A-Za-z0-9_.:/\-]{3,}|\bv?\d+\.\d+(?:\.\d+)+\b|\bv?\d+\.\d+\b(?=[^%]|$)")
STOPT = set("""vulnerability vulnerabilities attacker attackers remote remotely allows allow allowed local version versions prior
through before after could would which where there their these those application applications arbitrary execute execution code
user users issue issues affected affects product products component components function functions value values
improper insufficient validation input output access control memory buffer overflow heap stack denial service crafted
specially malicious leads lead leading cause causes caused result results resulting via when while within without other
this that with from have been being into onto over under only also such than then them they will multiple several
information disclosure sensitive privilege privileges escalation authentication authenticated unauthenticated
request requests file files data server client web page site script scripting cross injection command commands sql
earlier later including include includes included discovered found reported fixed fix fixes patch patched update
updates release releases security unspecified unknown vectors vector parameter parameters cve-id cve
github gitlab repository heap-based stack-based use-after-free out-of-bounds null pointer dereference unprivileged
low-privileged high-privileged attacker-controlled user-supplied""".split())
ROWSKIP = re.compile(r"^(?:[A-Z]{2,6}-\d{4}-\d+|[\d.,%$ ]+|n/?a|none|yes|no|high|low|medium|moderate|critical)$", re.I)


def desc_terms(desc):
    out = set()
    for i, m in enumerate(TERM.finditer(desc)):
        w = m.group(0).strip(".:/-")
        lw = w.lower()
        if len(lw) < 4 or lw in STOPT:
            continue
        if re.search(r"[A-Z].*[A-Z]|[a-z][A-Z]|\d|[_.:/]", w) or (w[0].isupper() and i > 0) or len(lw) >= 9:
            out.add(lw)
    return out


def has_terms(text_l, terms, need):
    n = 0
    for t in terms:
        if t in text_l:
            n += 1
            if n >= need:
                return True
    return False


def canon(b):
    return ODDCVE.sub(lambda m: "CVE-%s-%s" % ((m.group(1) or m.group(3)), (m.group(2) or m.group(4))), b)


def bnorm(b):
    return hashlib.md5(re.sub(r"\d+", "#", b.lower()).encode()).digest()[:8]


def block_rule(b, host_set, cross, code_doc):
    s = b.strip()
    if host_set and bnorm(b) in host_set:
        return "furniture"
    if len(b) >= 80 and bnorm(b) in cross:
        return "furniture_cross"
    if s in UI_EXACT or UI_RX.search(s):
        return "ui"
    if EXPLAIN_RX.search(s):
        return "explain"
    if len(s) <= 300 and COOKIE.search(s) and COOKIE2.search(s):  # short blocks only: a huge block can mention cookies anywhere
        return "cookie"
    if PKG.match(s) or s.lower() in ARCH:
        return "package"
    hx = sum(len(m) for m in HEX.findall(s))
    if hx and hx >= 0.5 * len(s.replace(" ", "")):
        return "checksum"
    if code_doc and not CVE.search(s) and not VULN.search(s) and len(CODEISH.findall(s)) >= max(3, 0.03 * len(s)):
        return "code"
    return None


def table_row(blocks, is_cve, i):
    for h in range(i - 1, max(-1, i - 200), -1):
        if not HDR.match(blocks[h].strip()):
            continue
        cols, k = [blocks[h]], h + 1
        while k < len(blocks) and not is_cve[k] and len(blocks[k]) <= 40 and len(cols) < 10:
            cols.append(blocks[k]); k += 1
        if k >= len(blocks) or not is_cve[k] or len(cols) < 2 or k > i:
            return None
        cells, j = [], i + 1
        while j < len(blocks) and not is_cve[j] and len(cells) < len(cols) - 1 and len(blocks[j]) <= 200:
            cells.append(blocks[j]); j += 1
        ctx, c0 = [], h - 1
        while c0 >= 0 and len(ctx) < 2 and not is_cve[c0]:
            bb = blocks[c0]
            if len(bb) >= 40 or HEADLIKE.match(bb):
                ctx.insert(0, bb)
            else:
                break
            c0 -= 1
        n_rows, m = 0, k
        while m < len(blocks) and not HDR.match(blocks[m].strip()):
            n_rows += is_cve[m]; m += 1
        row = "Row: " + blocks[i] + ((" | " + " | ".join(cells)) if cells else "")
        parts = ([(SH_CTX % max(n_rows, 1)) + " " + " ".join(ctx)] if ctx else []) + ["Table columns: " + " | ".join(cols), row]
        return "\n".join(parts), len(CVE.sub("", " ".join(ctx + cells)).strip())
    return None


HUNK_MIN, HUNK_SPLIT = 5000, re.compile(r"(?=\bIndex: |@@ -\d|\bdiff --git )")


ASSET_PATH = re.compile(r"\.(?:css|scss|less|svg|png|jpe?g|gif|webp|ico|bmp|woff2?|ttf|eot|otf|map|po|pot|mo|lock|min\.js|min\.css)\b"
                        r"|(?:^|/)(?:fonts?|images?|img|icons?|vendor|node_modules|dist|build|languages|lang|i18n)/|demo\.html?\b|"
                        r"package-lock\.json|composer\.lock|yarn\.lock", re.I)
SECCODE = re.compile(r"esc_(?:html|attr|url|js|textarea|sql)|sanitize_|wp_kses|wp_verify_nonce|check_(?:admin|ajax)_referer|"
                     r"current_user_can|\bnonce|htmlspecialchars|htmlentities|strip_tags|addslashes|real_escape|->prepare\(|\bprepare\(|"
                     r"intval\(|absint\(|is_numeric|filter_var|filter_input|escapeshell|realpath\(|basename\(|permission|authori[sz]|"
                     r"authenticat|csrf|xss|sql.?injection|validat|allow.?list|white.?list|deny.?list|black.?list|bounds|overflow|"
                     r"length\s*[<>]=?|sizeof|memcpy|strncpy|snprintf|free\(|null", re.I)
FILE_HDR = re.compile(r"(?:Index: |diff --git a/|\+\+\+ b?/?)(\S+)")


def _split_hunks(text):
    """== HUNK_SPLIT.split(text) (zero-width split before "Index: ", "@@ -<digit>", "diff --git "; \\b before the words),
    found with str.find instead of a regex scan at every position (\\b, \\d and \\w match str.isalnum/isdecimal exactly)"""
    pos = set()
    for lit, wb in (("Index: ", True), ("diff --git ", True), ("@@ -", False)):
        i = text.find(lit)
        while i >= 0:
            if wb:
                ok = i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
            else:
                ok = i + 4 < len(text) and text[i + 4].isdecimal()
            if ok:
                pos.add(i)
            i = text.find(lit, i + 1)
    if not pos:
        return [text]
    cuts = sorted(pos)
    return [text[a:b] for a, b in zip([0] + cuts, cuts + [len(text)])]


_HUNKS = {}


def _hunks(text):
    """per text, independent of the CVE: [(hunk, lower-cased hunk, in an asset file, changes security-relevant code)]"""
    r = _HUNKS.get(text)
    if r is None:
        parts = _split_hunks(text)
        if len(parts) == 1:
            r = None, []
        else:
            out, cur_file = [], ""
            for h in parts[1:]:
                m = FILE_HDR.match(h)
                if m:
                    cur_file = m.group(1)
                asset = bool(ASSET_PATH.search(cur_file))
                out.append((h, None if asset else h.lower(), asset, (not asset) and bool(SECCODE.search(h))))
            r = parts[0], out
        if len(_HUNKS) > 8:  # one document's texts; bounded so giant changesets do not pile up per worker
            _HUNKS.clear()
        _HUNKS[text] = r
    return r


def trim_hunks(text, c, dterms):
    """Large diff/changeset text (trim code and diffs to what a teacher needs; revised 2026-10-11 after the
    5 MB trac changesets): split at file and hunk markers; drop asset files (fonts, images, CSS, minified JS, maps,
    translations, lock files, vendor/build trees, demo HTML); keep a hunk only when it names the CVE, carries a version or
    identifier from its description or two description terms, or changes security-relevant code (escaping, sanitizing,
    nonce/capability/permission checks, prepared queries, bounds and length checks). The text before the first marker
    (commit message, file list) is kept. Returns (text, chars cut). The split and per-hunk checks are cached per text,
    since one changeset is trimmed once for every CVE attached to it."""
    head, hunks = _hunks(text)
    if head is None:
        return text, 0
    strong = {t for t in dterms if re.search(r"\d|[_./:]", t)}
    cl = c.lower()
    keep = [head]
    for h, hl, asset, sec in hunks:
        if asset:
            continue
        if cl in hl or any(t in hl for t in strong) or has_terms(hl, dterms, 2) or sec:
            keep.append(h)
    out = "".join(keep)
    if len(CVE.sub("", out).strip()) < 40:
        out = ""
    return out, len(text) - len(out)


_LINES = {}


def list_trim(text, c, dterms):
    """Changelogs, release notes, programs/paper lists and commit logs (> LIST_MIN chars): keep only the lines that name the
    CVE, carry a strong description term (a version or an identifier with _ . / :) or two description
    terms, with 3 lines before and 15 after each. Returns (text, signal lines). Lines are split and lower-cased once per text."""
    r = _LINES.get(text)
    if r is None:
        lines = text.split("\n")
        r = lines, [ln.lower() for ln in lines]
        if len(_LINES) > 8:
            _LINES.clear()
        _LINES[text] = r
    lines, lows = r
    strong = {t for t in dterms if re.search(r"\d|[_./:]", t)}
    cl = c.lower()
    keep, nsig = set(), 0
    for i, lo in enumerate(lows):
        if i == 0 and lines[0].startswith("[Shared"):
            keep.add(0); continue
        if cl in lo or any(t in lo for t in strong) or has_terms(lo, dterms, 2):
            nsig += 1
            keep.update(range(max(0, i - 3), min(len(lines), i + 16)))
    out = "\n".join(lines[i] for i in sorted(keep))
    return out, nsig


ADV_URL = re.compile(r"(?:^|[/=_.-])([a-z]{2,10}[-_]?\d{2,4}[-_]\d{1,6})(?:\.[a-z]{2,5})?/?$", re.I)


def redirected(url, text):
    """After review of set 3 (Adobe apsb16-32 -> generic help portal): a page naming no CVE whose URL ends in an
    advisory identifier (apsb16-32, be-2022-0008, tr-24-1408) that its text never contains (lower-case, - _ and spaces
    ignored) and that uses no vulnerability vocabulary at all is a redirect or landing page, not the advisory (real
    write-ups that never repeat their own id -- TYPO3, QNAP, WatchGuard, researcher blogs -- all use that vocabulary)."""
    m = ADV_URL.search((url or "").split("#")[0].split("?")[0])
    if not m or VULN_IN(text) or CODE_URL.search(url or ""):  # commits/patches (SQUID-2023_8.patch) are code, kept
        return False
    norm = lambda s: re.sub(r"[-_\s]", "", s.lower())
    return norm(m.group(1)) not in norm(text)


def root_url(u):
    import urllib.parse as up
    p = up.urlparse(u or "")
    return (p.path or "/").rstrip("/") in ("", "/index.html", "/index.php", "/home", "/en", "/en_us", "/en-us") and not p.query


def shell_page(t):
    if VULN_IN(t) or CVE_IN(t):
        return False
    lines = [x.strip() for x in t.split("\n") if x.strip()]
    return any(SHELL_LINE.match(x) for x in lines[:12])


G = {}


def init():
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # globals (boiler model, NVD reference map, description terms) come by fork


def doc_sections(line):
    """One evidence document -> masked section rows (one per attached CVE) and removal counters."""
    G["log_dropped"] = []
    t0 = time.time()
    out, cnt, removed = _doc_sections(line)
    cnt["_dropped"] = G["log_dropped"]
    mcache = {}
    for s in out:
        k = hash(s["text"])
        if k not in mcache:
            mcache[k] = mv.mask(s["text"])
        mt, mc = mcache[k]
        for k, v in mc.items():
            cnt["mask_" + k] += v
        s.update(text=mt, text_sha256=hashlib.sha256(mt.encode()).hexdigest(), chars=len(mt), masked=mc)
    dt = time.time() - t0
    if dt > 10:
        cnt["_slow"] = [(line[12:line.index('"', 12)], round(dt, 1), len(out))]
    return out, cnt, removed


def doc_sections_indexed(item):
    """Unordered dispatch (big pages no longer hold up a batch): the document's position in the store rides along as 'seq' so
    packet order is the same as with ordered dispatch."""
    i, line = item
    out, cnt, removed = doc_sections(line)
    for s in out:
        s["_seq"] = i
    return out, cnt, removed


def _page_blocks(text, host_set, code_doc, cnt, removed):
    """the page's blocks after normalization (whitespace collapsed, odd CVE separators fixed) and the block rules, each with
    its lower-cased text and CVE ids (computed once per block), plus every CVE id on the page before removal"""
    blocks, lows, ids, page_all = [], [], [], set()
    cross = G["cross"]
    for raw in text.split("\n\n"):
        b = " ".join(raw.split())  # == re.sub(r"\s+", " ", raw).strip(): \s and str.isspace agree on every code point
        if not b:
            continue
        low = b.lower()
        if "cve" in low:
            b2 = canon(b)
            if b2 != b:
                b, low = b2, b2.lower()
        cves = {c.upper() for c in CVE.findall(b)} if "cve-" in low else set()
        page_all |= cves  # the page's CVEs, counted before furniture is removed
        r = _block_rule_page(b, low, cves, host_set, cross, code_doc)
        if r:
            removed[r] += len(b); cnt["blocks_" + r] += 1
            continue
        blocks.append(b); lows.append(low); ids.append(cves)
    return blocks, lows, ids, page_all


_HEX_BYTES = b"0123456789abcdefABCDEF"
_CODE_CHARS = "{};=<>()$[]"
_DIGITS = re.compile(r"\d+")
_BNORM = {}


def _bnorm_low(low):
    """bnorm() of a block from its lower-cased text, cached per worker: furniture blocks (menus, footers) repeat on
    thousands of pages"""
    h = _BNORM.get(low)
    if h is None:
        if len(_BNORM) > 500000:
            _BNORM.clear()
        h = _BNORM[low] = hashlib.md5(_DIGITS.sub("#", low).encode()).digest()[:8]
    return h


def _block_rule_page(s, low, cves, host_set, cross, code_doc):
    """block_rule for a normalized page block (s is stripped; low = s.lower(); cves = its CVE ids). Same decisions in the same
    order; the hex and code checks first count characters, so their regexes run only when the rule can fire."""
    if host_set and _bnorm_low(low) in host_set:
        return "furniture"
    if len(s) >= 80 and _bnorm_low(low) in cross:
        return "furniture_cross"
    if s in UI_EXACT or UI_RX.match(s):  # every UI_RX branch is anchored with ^
        return "ui"
    if EXPLAIN_RX.match(s):  # both branches anchored with ^
        return "explain"
    if len(s) <= 300 and COOKIE.search(s) and COOKIE2.search(s):
        return "cookie"
    if PKG.match(s) or low in ARCH:
        return "package"
    a = s.encode("ascii", "ignore")  # hex digits are ASCII; bytes.translate deletes in C
    nhex = len(a) - len(a.translate(None, _HEX_BYTES))
    if nhex >= 32:
        nospace = len(s) - s.count(" ")
        if nhex >= 0.5 * nospace:  # otherwise the hex runs cannot reach half the block
            hx = sum(len(m) for m in HEX.findall(s))
            if hx and hx >= 0.5 * nospace:
                return "checksum"
    if code_doc and not cves:
        ncode = sum(s.count(ch) for ch in _CODE_CHARS)  # == len(CODEISH.findall(s))
        if ncode >= max(3, 0.03 * len(s)) and not VULN_IN(s):
            return "code"
    return None


class _Page:
    """per-page lookups the attribution rules share across the CVEs attached to one document"""

    def __init__(self, blocks, lows, ids):
        self.blocks, self.lows, self.ids = blocks, lows, ids
        self.is_cve = [bool(s) for s in ids]
        self.page = set().union(*ids) if ids else set()
        self.dedicated, self.listed = collections.defaultdict(list), collections.defaultdict(list)
        for i, s_ in enumerate(ids):
            for c_ in s_:
                (self.dedicated if len(s_) == 1 else self.listed)[c_].append(i)
        self._rest, self._rows = {}, {}
        self.style = "header"
        if len(self.page) > 1:
            before = sum(1 for i, b in enumerate(blocks[:-1]) if b.startswith("Description:") and self.is_cve[i + 1])
            after = sum(1 for i, b in enumerate(blocks[1:], 1) if b.startswith("Description:") and self.is_cve[i - 1])
            if before > after:
                self.style = "footer"

    def rest(self, i):
        """block i without its CVE ids"""
        r = self._rest.get(i)
        if r is None:
            r = self._rest[i] = CVE.sub("", self.blocks[i])
        return r

    def only_ids(self, i):
        return self.is_cve[i] and len(self.rest(i).strip(" :,-;()")) < 60

    def credit_line(self, i):
        return self.is_cve[i] and bool(CVE_LEAD.match(self.blocks[i])) and len(self.blocks[i]) < 160

    def content(self, i):
        return len(self.rest(i).strip(" :,-;().")) >= 40

    def row_terms(self, c_):
        """the short cells right after this CVE's own id (table-row terms), lower-cased"""
        if c_ in self._rows:
            return self._rows[c_]
        out, blocks = set(), self.blocks
        for i in self.dedicated.get(c_, []):
            rest = self.rest(i).strip(" :,-;()|")
            cand = ([rest] if 4 <= len(rest) <= 80 else []) + [blocks[j] for j in range(i + 1, min(i + 4, len(blocks)))
                                                                if not self.is_cve[j] and len(blocks[j]) <= 80]
            for t in cand:
                t = t.strip(" ()[]:,;|").lower()
                if len(t) >= 6 and not ROWSKIP.match(t) and t not in STOPT:
                    out.add(t)
        self._rows[c_] = out
        return out


def _attribute(P, c, attached_all, page_all, cnt):
    """(text, method) of this CVE's section of the page, or None when the page holds nothing usable for it"""
    blocks, lows, ids, is_cve, page = P.blocks, P.lows, P.ids, P.is_cve, P.page
    if (not page or page == {c}) and page_all <= {c}:
        body = "\n".join(blocks)
        if not page_all and len(attached_all) > 1:
            return (SH_PAGE % len(attached_all)) + "\n" + body, "shared_attributed"
        return body, "single"
    if not page:
        cnt["sections_unusable_ids_only_in_furniture"] += 1
        return None
    cand = P.dedicated.get(c, []) + P.listed.get(c, [])
    tiers = [("dedicated_content", [i for i in cand if len(ids[i]) == 1 and P.content(i)]),
             ("listed_content", [i for i in cand if 1 < len(ids[i]) <= 3 and P.content(i)]),
             ("dedicated_bare", [i for i in cand if len(ids[i]) == 1 and not P.content(i)]),
             ("listed", [i for i in cand if len(ids[i]) > 1])]
    hit_kind, hits = next(((k, v) for k, v in tiers if v), ("listed", []))
    if not hits:
        cnt["sections_unusable_not_named"] += 1  # rev10 builder rule: a page naming other CVEs but not this one is skipped
        return None
    keep = set()
    for i in hits:
        keep.add(i)
        if P.style == "footer":
            j = i - 1
            while j >= 0 and (P.only_ids(j) or P.credit_line(j)):  # a run of "CVE-x: researcher" lines shares one entry
                keep.add(j); j -= 1
            while j >= 0 and not is_cve[j] and i - j <= 12:
                keep.add(j)
                if HEADING.match(blocks[j]) and not CVE.search(blocks[j]):
                    break
                j -= 1
        else:
            j = i + 1
            while j < len(blocks) and P.only_ids(j):
                j += 1
            while j < len(blocks) and not is_cve[j] and j - i <= 12:
                if j > i + 1 and lows[j].rstrip(":") in STOP_HEADINGS:
                    break
                keep.add(j); j += 1
    method = "shared" if hit_kind == "listed" else "multi"
    if len(page) <= 20:  # write-up linked to this CVE by its table-row terms or description terms
        mine, dterms = P.row_terms(c), G["desc"].get(c, set())
        others = set()
        for o_ in page - {c}:
            others |= P.row_terms(o_)
        others -= mine
        added = 0
        for j, b in enumerate(blocks):
            if is_cve[j] or len(b) > 160 or j in keep:
                continue
            bl = lows[j]
            if any(t in bl for t in others):
                continue
            if any(t in bl for t in mine) or has_terms(bl, dterms, 2):
                k = j
                while k < len(blocks) and k - j < 80 and not is_cve[k]:
                    if k > j and len(blocks[k]) <= 160 and any(t in lows[k] for t in others):
                        break
                    keep.add(k); added += 1; k += 1
        if added:
            method += "_writeup"; cnt["writeup_blocks_added"] += added
    text = "\n".join(blocks[k] for k in sorted(keep))
    if len(CVE.sub("", text).strip()) < 40:
        tr = table_row(blocks, is_cve, hits[0])
        if tr and tr[1] >= 20:
            return tr[0], "table_row"
        # entry not separable: keep the page with every CVE id in place (after review of CVE-2023-42870)
        return (SH_UNSEP % len(page)) + "\n" + "\n".join(blocks), "shared_unseparated"
    return text, method


SHARED_HEAD = re.compile(r"^\[Shared [^\]]*\]\n?")
_BAD_CHARS = ["\ufffd"] + [chr(i) for i in range(32) if chr(i) not in "\n\t"]


def _doc_sections(line):
    """One evidence document -> unmasked section rows (one per attached CVE) and counters (rule counts, chars removed)."""
    x = json.loads(line)
    cnt = collections.Counter()
    removed = collections.Counter()
    cves_want = G.get("want")
    if x["kind"] == "bulk":
        return bulk_section(x, cnt, removed)
    if "nonevidence" in x["flags"]:
        cnt["doc_nonevidence_" + x["flags"]["nonevidence"]] += 1
        return [], cnt, removed
    url, host = x["url"], x["host"] or ""
    attached_all = sorted(set(c.upper() for c in x["cves"]) | set(G["refc"].get(url, ())))
    attached = [c for c in attached_all if c in cves_want] if cves_want is not None else attached_all
    if not attached:
        return [], cnt, removed
    code_doc = bool(CODE_URL.search(url or ""))
    blocks, lows, ids, page_all = _page_blocks(x["text"], G["host"].get(host), code_doc, cnt, removed)
    if not page_all and redirected(url, x["text"]):
        cnt["sections_unusable_redirected"] += len(attached)
        return [], cnt, removed
    if FILE_VIEW.search(url or "") and blocks:
        sig = [bool(ids[i] or VULN_IN(b)) for i, b in enumerate(blocks)]
        keepi = {j for i, f in enumerate(sig) if f for j in (i - 1, i, i + 1) if 0 <= j < len(blocks)}
        for i, b in enumerate(blocks):
            if i not in keepi:
                removed["file_view_no_signal"] += len(b); cnt["blocks_file_view_no_signal"] += 1
        kept = [i for i in range(len(blocks)) if i in keepi]
        blocks, lows, ids = [blocks[i] for i in kept], [lows[i] for i in kept], [ids[i] for i in kept]
    P = _Page(blocks, lows, ids)
    out, lower_cache = [], {}
    full_chars = sum(len(b) for b in blocks)
    for c in attached:
        r = _attribute(P, c, attached_all, page_all, cnt)
        if r is None:
            continue
        text, method = r
        dterms = G["desc"].get(c, set())
        if code_doc and len(text) > HUNK_MIN:
            text, cut = trim_hunks(text, c, dterms)
            if cut:
                removed["code_hunk_no_signal"] += cut; cnt["sections_code_hunks_trimmed"] += 1
        if len(text) > LIST_MIN and method in ("single", "shared_attributed", "shared_unseparated") and \
                (LIST_URL.search(url or "") or len(COMMIT_LINE.findall(text)) >= 20):
            text, kept_l = list_trim(text, c, dterms)
            if kept_l == 0:
                cnt["sections_unusable_list_no_signal"] += 1; removed["list_no_signal"] += len(text); continue
            method += "_listtrim"; cnt["sections_list_trimmed"] += 1
        if len(CVE.sub("", SHARED_HEAD.sub("", text)).strip()) < 40:
            cnt["sections_unusable_empty"] += 1; continue
        if shell_page(text):
            cnt["sections_unusable_shell"] += 1; continue
        head = text[:5000]
        bad = sum(head.count(ch) for ch in _BAD_CHARS)  # replacement and control characters (not newline or tab)
        if bad > 0.05 * min(len(text), 5000):
            cnt["sections_unusable_binary"] += 1; removed["binary"] += len(text); continue
        # target signal (after review): required of pages that name no CVE and are cited for several CVEs
        # (shared_attributed) and of site-root pages; other single-CVE pages (commits, issues, posts) are kept as they are
        if method == "shared_attributed" or root_url(url):
            tl = lower_cache.get(text)
            if tl is None:
                tl = lower_cache[text] = text.lower()
            ok = c in text.upper() or has_terms(tl, dterms, 2) or (
                len(attached_all) <= 10 and has_terms(tl + " " + (url or "").lower(), dterms, 1))
            if not ok:
                cnt["sections_unusable_no_target_signal"] += 1; removed["no_target_signal"] += len(text)
                if G.get("log_dropped") is not None:
                    G["log_dropped"].append({"cve": c, "doc_id": x["doc_id"], "url": url, "method": method, "chars": len(text), "head": text[:300]})
                continue
        cnt["sections_" + method] += 1
        removed["attribution_other_cves"] += max(0, full_chars - len(text)) if method in ("multi", "shared", "table_row") else 0
        out.append({"cve": c, "doc_id": x["doc_id"], "kind": "reference", "stage": x["stage"], "url": url, "host": host,
                    "method": method, "n_page_cves": len(P.page), "fetch": x.get("fetch"), "text": text})
    cnt["docs_reference"] += 1
    return out, cnt, removed


def bulk_section(x, cnt, removed):
    cves_want = G.get("want")
    cve = x["cves"][0]
    if cves_want is not None and cve not in cves_want:
        return [], cnt, removed
    t = x["text"]
    if x["stage"] == "cvelist":
        keep = []
        for ln in t.split("\n")[1:]:
            s = ln.strip()
            if s.startswith("Weakness:") and s != "Weakness: n/a":
                keep.append(s)
            elif s.startswith("Affected:") and re.sub(r"n/a|\(affected\)|[:\s]", "", s[9:]):
                keep.append(s)
        removed["cvelist_description"] += len(t) - len("\n".join(keep))
        t = "\n".join(keep)
    else:
        keep = []
        for ln in t.split("\n"):
            r = block_rule(ln, None, G["cross"], False) if ln.strip() else "blank"
            if r:
                removed[r] += len(ln)
            else:
                keep.append(ln)
        t = "\n".join(keep)
    if len(CVE.sub("", t).strip()) < 40:
        cnt["bulk_unusable_empty_" + x["stage"]] += 1
        return [], cnt, removed
    cnt["sections_bulk_" + x["stage"]] += 1
    return [{"cve": cve, "doc_id": x["doc_id"], "kind": "bulk", "stage": x["stage"], "url": x.get("source_doc"), "host": None,
             "method": "single", "n_page_cves": 1, "fetch": x.get("fetch"), "text": t}], cnt, removed


ORDER = {"shared_unseparated": 5, "single_listtrim": 0, "shared_attributed_listtrim": 4, "shared_unseparated_listtrim": 5, "single": 0, "multi": 1, "multi_writeup": 1, "table_row": 2, "shared": 3, "shared_writeup": 3, "shared_attributed": 4}


def assemble_shard(job):
    k, lines, path = job
    ctr, dch = collections.Counter(), 0
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=4) as o:
        for l in lines:
            p = json.loads(l)
            secs = sorted(G["by_cve"].get(p["cve"], []), key=lambda s: (ORDER.get(s["method"], 9), len(s["text"]), s["_seq"]))
            seen, kept = set(), []
            for s in secs:
                h = hashlib.sha1(s["text"].encode()).digest()
                if h in seen:
                    dch += len(s["text"]); ctr["sections_duplicate_in_packet"] += 1; continue
                seen.add(h)
                kept.append({kk: vv for kk, vv in s.items() if kk != "_seq"})
            desc, dc = mv.mask(p["description"])
            o.write(json.dumps({"cve": p["cve"], "split": p["split"], "holdout": p["holdout"], "published": p["published"],
                                "cna_source": p["cna_source"], "description": desc, "sections": kept,
                                "chars": len(desc) + sum(s["chars"] for s in kept)}, ensure_ascii=False) + "\n")
            ctr["packets"] += 1
    return path, ctr, dch


def nvd_maps(pages):
    cache = os.path.join(os.path.dirname(pages.rstrip("/")), "refmap.json.gz")  # url -> citing CVEs, built once from the pull
    if os.path.exists(cache):
        with gzip.open(cache, "rt") as f:
            return json.load(f)
    refc = collections.defaultdict(set)
    for p in sorted(glob.glob(os.path.join(pages, "page_*.json.gz"))):
        with gzip.open(p, "rt", encoding="utf-8") as f:
            for v in json.load(f)["vulnerabilities"]:
                c = v["cve"]
                for r in c.get("references", []):
                    refc[r["url"]].add(c["id"])
    out = {u: sorted(s) for u, s in refc.items()}
    with gzip.open(cache + ".tmp", "wt") as f:
        json.dump(out, f)
    os.replace(cache + ".tmp", cache)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True); ap.add_argument("--boiler", required=True); ap.add_argument("--nvd", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--cves", help="restrict to these CVEs (one per line)")
    ap.add_argument("--workers", type=int, default=max(1, mp.cpu_count() - 2))
    a = ap.parse_args()
    t0 = time.time(); os.makedirs(a.out, exist_ok=True)
    want = set(open(a.cves).read().split()) if a.cves else None
    G["refc"] = nvd_maps(a.nvd)
    with open(a.boiler, "rb") as f:
        b = pickle.load(f)
    G["host"], G["cross"], G["want"] = b["host_furniture"], b["cross_site"], want
    G["desc"] = {}
    with gzip.open(os.path.join(a.evidence, "packets.jsonl.gz"), "rt", encoding="utf-8") as f:
        for l in f:
            p = json.loads(l)
            if want is None or p["cve"] in want:
                G["desc"][p["cve"]] = desc_terms(p["description"])
    print(f"refc {len(G['refc'])} urls, terms for {len(G['desc'])} CVEs {time.time()-t0:.0f}s", flush=True)
    dropped_log = gzip.open(os.path.join(a.out, "dropped_no_target_signal.jsonl.gz"), "wt", encoding="utf-8")
    tot, rem = collections.Counter(), collections.Counter()
    by_cve = collections.defaultdict(list)
    proc = subprocess.Popen(["pigz", "-dc", os.path.join(a.evidence, "docs.jsonl.gz")], stdout=subprocess.PIPE)

    pool = mp.get_context("fork").Pool(a.workers, initializer=init)
    try:
        src = enumerate(io.TextIOWrapper(proc.stdout, encoding="utf-8"))
        for i, (secs, cnt, removed) in enumerate(pool.imap_unordered(doc_sections_indexed, src, chunksize=4)):
            for sl in cnt.pop("_slow", []):
                print("slow document", sl, flush=True)
            for d_ in cnt.pop("_dropped", []):
                dropped_log.write(json.dumps(d_, ensure_ascii=False) + "\n")
            tot.update(cnt); rem.update(removed)
            for s in secs:
                by_cve[s["cve"]].append(s)
            if i % 100000 == 0:
                print(f"{i} docs {time.time()-t0:.0f}s", flush=True)
        pool.close(); pool.join()
    except KeyboardInterrupt:
        print("interrupted"); return 130
    finally:
        pool.terminate(); pool.join(); proc.kill(); proc.wait(); dropped_log.close()
    print(f"documents done {time.time()-t0:.0f}s", flush=True)
    packets_in = os.path.join(a.evidence, "packets.jsonl.gz")
    # packet assembly in parallel: contiguous shards of the packet list, one gzip member file per shard, joined in order
    G["by_cve"] = by_cve
    with gzip.open(packets_in, "rt", encoding="utf-8") as f:
        plines = [l for l in f if want is None or l[9:l.index('"', 9)] in want]
    step = max(1, len(plines) // (a.workers * 4) + 1)
    shards = [(k, plines[j:j + step], os.path.join(a.out, f".part{k:05d}.gz")) for k, j in enumerate(range(0, len(plines), step))]
    del plines
    pool2 = mp.get_context("fork").Pool(a.workers, initializer=init)
    parts, dup_chars = [], 0
    try:
        for path, ctr, dch in pool2.imap(assemble_shard, shards):
            parts.append(path); tot.update(ctr); dup_chars += dch
        pool2.close(); pool2.join()
    except KeyboardInterrupt:
        print("interrupted"); return 130
    finally:
        pool2.terminate(); pool2.join()
    with open(os.path.join(a.out, "packets_view.jsonl.gz.tmp"), "wb") as out_f:
        for path in parts:
            with open(path, "rb") as pf:
                while True:
                    b = pf.read(1 << 24)
                    if not b:
                        break
                    out_f.write(b)
            os.remove(path)
    os.replace(os.path.join(a.out, "packets_view.jsonl.gz.tmp"), os.path.join(a.out, "packets_view.jsonl.gz"))
    rem["duplicate_in_packet"] += dup_chars
    sh = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
    meta = {"script_sha256": sh(os.path.abspath(__file__)), "masker_sha256": sh(mv.__file__), "boiler": a.boiler,
            "boiler_sha256": sh(a.boiler), "evidence": a.evidence, "restricted_to": a.cves, "counts": dict(sorted(tot.items())),
            "chars_removed_by_rule": dict(sorted(rem.items(), key=lambda kv: -kv[1])), "seconds": round(time.time() - t0), "workers": a.workers}
    json.dump(meta, open(os.path.join(a.out, "clean_meta.json"), "w"), indent=1)
    print(json.dumps(meta, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
