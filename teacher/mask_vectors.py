"""CVSS masking for the teacher/student view (production rewrite 2026-10-12 of the v4f rules).

What is masked (rulings: 2026-10-10 and 2026-10-11 -- every printed CVSS vector and score, CVSS metric tables,
severity words in CVSS context; vendor impact ratings such as Red Hat "Important" stay):
  vectors       CVSS v2/v3.x/v4 vector strings, spaced, truncated or mangled               -> "[CVSS vector masked]"
  table values  metric values in tables with >= 3 distinct CVSS metric labels within 1,500 characters, and orphan
                value lines next to a CVSS line                                            -> "[masked]"
  scores        numbers after CVSS/score anchors, beside vectors, in score columns, and in the written forms the
                review rounds found ("Score: 8.0 (High)", "High 8.2", "cvss_v3 : 7.5", "NIST 7.1", "-> 9.0", ...)
  severities    severity words beside a masked score or after a CVSS severity label
Labels stay. Version numbers ("CVSS v3.1", "ppp 2.4.2") are never masked.

How it runs (2026-10-12 rewrite, output identical to the v4f masker, pinned at versions/mask_vectors_93bc8f0b.py):
every rule is a regular expression, and Python's regex engine costs ~20-35 ns per character per full-text scan, so
running ~25 rules over every character was the cost. Each rule family can only match near its own trigger words (a
vector contains "AV:" or "CVSS"; a score rule contains "score", "cvss", "severity", a severity word beside a decimal,
...), so the rules scan only the zones around those triggers (found with
str.find on the lower-cased text). Zone scans reproduce full-text scans exactly: a match must start inside a zone,
scanning resumes where the previous match ended, lookarounds see the whole text, and a match that could be cut by the
zone's look-ahead margin falls back to the full-text scan of that text. Texts whose lower-cased form changes length
or that hold characters re.I folds differently from str.lower() (rare Unicode), and any fallback, take the plain
full-text path. Measured 2026-10-12: 162 ns/char against 1,006 for the v4f code (single process, 3,000-text sample),
identical output on all 1,106,836 texts of the v8 mask cache. Pass 2 (2026-10-12): on long texts the trigger zones are
found by exact RE2 equivalents (fastre.py) of the trigger words; identical again on all 1,106,836 texts, 2,098 CPU-s
against 2,380.

API: mask(text) -> (masked_text, counts); mask_spans(text, adjacent=True) -> (spans, counts); the rule helpers
sev_adjacent(text), value_runs(text) and more_forms(text) are also used by the measuring tools.

Production (2026-10-25): the store chain masks through teacher/masker.py -- the maskrs kernel built from the patterns and
constants defined here, plus the residual pass. This module's Python implementation is the rule reference
(measuring tools, difftests). Import it as a package module (repo root on PYTHONPATH): from teacher import mask_vectors.
"""
import bisect
import re

from teacher import fastre

VEC_V3 = r"(?:CVSS:3\.[01]\s*/\s*)?AV\s*:\s*[NALP]\s*/\s*AC\s*:\s*[LH]\s*/\s*PR\s*:\s*[NLH]\s*/\s*UI\s*:\s*[NR]\s*/\s*S\s*:\s*[UC]\s*/\s*C\s*:\s*[HLN]\s*/\s*I\s*:\s*[HLN]\s*/\s*A\s*:\s*[HLN](?:\s*/\s*[A-Z]{1,3}\s*:\s*[A-Z])*"
VEC_V2 = r"\(?AV:[LAN]/AC:[HML]/Au:[MSN]/C:[NPC]/I:[NPC]/A:[NPC]\)?(?:/[A-Za-z]{1,3}:[A-Z]{1,3})*"
VEC_V4 = r"CVSS:4\.0(?:\s*/\s*[A-Z]{1,3}(?:\s*:\s*[A-Z]?)?)+/?"
_S = r"[ \t]*"
_P = lambda k: _S.join(k) + _S + ":" + _S + "[A-Za-z]"  # a metric pair with stray spaces anywhere ("U I:R")
VEC_LOOSE = (r"(?:CVSS" + _S + r"[:v]?" + _S + r"[234](?:\.[01])?" + _S + r"[:/#]?" + _S + ")?" + _P("AV")
             + r"(?:" + _S + "/" + _S + r"(?:" + "|".join(_P(k) for k in ("AC", "Au", "PR", "UI", "AT", "S", "C", "I", "A", "VC", "VI", "VA", "SC", "SI", "SA", "E", "RL", "RC")) + r"))+"
             + r"(?:" + _S + r"/?" + _S + r"\.\.\.?|…)?")
VEC = re.compile(f"{VEC_V4}|{VEC_V3}|{VEC_V2}|{VEC_LOOSE}")
LABELS = (r"Attack\s+Vector|Access\s+Vector|Attack\s+Complexity|Access\s+Complexity|Attack\s+Requirements|"
          r"Privileges\s+Required|Authentication|User\s+Interaction|Scope|"
          r"(?:Product\s+|Subsequent\s+|Vulnerable\s+System\s+|Subsequent\s+System\s+)?Confidentiality(?:\s+Impact)?|"
          r"(?:Product\s+|Subsequent\s+|Vulnerable\s+System\s+|Subsequent\s+System\s+)?Integrity(?:\s+Impact)?|"
          r"(?:Product\s+|Subsequent\s+|Vulnerable\s+System\s+|Subsequent\s+System\s+)?Availability(?:\s+Impact)?|"
          r"Complexity|Automatable")
VALUE = (r"Adjacent\s+Network|Adjacent|Network|Local|Physical|Low|High|Medium|None|Required|Unchanged|Changed|"
         r"Partial|Complete|Single|Multiple|Present|Passive|Active|No|Yes")
CELL = re.compile(rf"\b(?P<label>{LABELS})\b[ \t]*[:\-|]?[ \t]*(?:\n[ \t]*)*(?P<vals>(?:\b(?:{VALUE})\b(?:[ \t]*(?:\n[ \t]*)*)){{1,3}})",
                  re.I)
ONE_VAL = re.compile(rf"\b(?:{VALUE})\b", re.I)
ANCHOR = re.compile(r"(?<!EPSS )\b(?:CVSS(?:\s*[:v]?\s*[234](?:\.[01])?(?![\d.,]))?(?:\s*(?:Base|Temporal|Environmental))?(?:\s*Scores?)?"
                    r"|(?:Base|Temporal|Environmental)\s+Scores?(?:\s+metrics)?|(?:base|cvss|temporal|environmental)_?score\"?|(?:Impact|Exploitability)\s+sub-?score|Severity|Score)\b", re.I)
NUM = re.compile(r"(?<![\d.,])(?:10[.,]0|\d[.,]\d)(?!\d|[.,]\d)")
SCORE_WIN, NEAR_CVSS, AFTER_VEC, SEV_WIN = 40, 300, 25, 12
INT_AFTER = re.compile(r"\s*[:\-=|]?\s*(?P<n>10|\d)(?![\d.,]\d|\.\d)(?=\s*(?:/\s*10)?\s*(?:$|\n|\(|\||-|\s+(?:critical|high|medium|moderate|low|none)\b))", re.I)
INT_SUB = re.compile(r"\s*[:\-=|]?\s*(?P<n>10|\d)(?![\d.,]\d|\.\d)")
SEV = re.compile(r"\b(?:critical|high|medium|moderate|low|none)\b", re.I)
SEV_ANCHOR = re.compile(r"(?:CVSS(?:\s*v?\s*[234](?:\.[01])?)?\s*(?:v[234](?:\.[01])?\s*)?(?:Base\s+)?(?:Severity|Rating)(?:\s+from\s+NVD)?|base_?severity\"?)\s*[:=\-]?\s*\"?(?P<s>critical|high|medium|moderate|low|none)\b", re.I)
_N = r"(?:10[.,]0|\d[.,]\d)(?!\d|[.,]\d)"
_SV = r"(?:critical|high|medium|moderate|low|none)"
SCORE_FORMS = re.compile(r"\bScores?\s*[:=\-]\s*(?P<n>" + _N + r")"
                         r"|\bscored\s+(?:it\s+)?(?:as\s+)?(?:an?\s+)?(?P<n2>" + _N + r")"
                         r"|\b(?P<s>" + _SV + r")\s*\(\s*(?P<n3>" + _N + r")\s*\)"
                         r"|(?<![\w.])(?P<n4>" + _N + r")\s*\(\s*(?P<s2>" + _SV + r")\s*\)"
                         r"|\bbase\s+scores?\b[^.\n]{0,80}?\brange\s+from\s+(?P<n5>" + _N + r")\s+to\s+(?P<n6>" + _N + r")"
                         r"|\b(?:rat|scor)(?:es|ed|ing)\b[^.\n]{0,50}?\bas\s+(?:an?\s+)?(?P<n7>" + _N + r")"
                         r"|\b(?:CVE|CVSS|base|overall|severity|risk)\s+(?:score|rating)\s*(?:is|of|was|:|=|-)?\s*(?:an?\s+)?(?P<n8>" + _N + r")"
                         r"|\bscore\s+of\s+(?P<n9>" + _N + r")", re.I)
SEV_LABEL = re.compile(r"\bSeverity\b\s*[:\-|]?\s*(?P<s>" + _SV + r")\b", re.I)
SEV_BEFORE = re.compile(r"\b(?P<s>critical|high|medium|moderate|low|none)\s*[(:\-|]?\s*$", re.I)
VERSIONS = {"2.0", "3.0", "3.1", "4.0"}
TABLE_HDR = re.compile(r"\bCVSS\s*(?:v?\s*[234](?:\.[01])?\s*)?(?:Base\s+)?Scores?\b|\bSeverity\s+CVSS\s+Score|\bCVSS\s+Fix\b", re.I)
COL_NUM = re.compile(r"(?<![\w.,/-])(?:10\.0|\d\.\d)(?![\w.,]\d|\.\d|%)")
COL_VERSION = re.compile(r"(?:\bv|version|ver\.?|build|release|rel\.?|update|patch|sp|r|kernel|php|java|python|node|windows|ios|android|os x|macos|\()\s*$", re.I)
TABLE_WIN = 300
VERSION_BEFORE = re.compile(r"(?:CVSS\s*[:v]?\s*|\bv)$", re.I)
SEV_NUM = re.compile(r"\s*[:\-]?\s*(?:(?:Critical|High|Medium|Moderate|Low|None)\s*)?\(?\s*(?P<n>10[.,]0|\d[.,]\d)(?![\d.,]\d)", re.I)
WINDOW, MIN_LABELS = 1500, 3
# v4d (2026-10-11, "broader masking"): a 0-10 decimal next to a severity word or "score", with only
# punctuation/markdown between (three patterns run separately so overlaps all mask): "**High 8.2**", "scores 6.7 Medium", "(Score 6.5)", "high CVE score (8.8".
_GAP = r"[\s*_`:|(\-]{0,6}"
_GAPC = r"[\s*_`:|(]{0,6}"
_SA = r"(?<![-\w])(?:critical|high|medium|moderate|low)(?!-\w)"
ADJ_A = re.compile(r"(?P<s>" + _SA + r")\b" + _GAP + r"(?P<n>" + _N + r")", re.I)          # "High 8.2"
ADJ_B = re.compile(r"(?<![\w.,])(?P<n>" + _N + r")" + _GAP + r"(?P<s>" + _SA + r")\b", re.I)  # "6.7 Medium"
ADJ_C = re.compile(r"\bscores?\b" + _GAPC + r"(?:(?:is|of|was|at)\s+)?(?:an?\s+)?(?<!-)(?P<n>" + _N + r")", re.I)  # "(Score 6.5)"
ADJ_VERSION = re.compile(r"(?:\bv|version|ver\.?|release|build|update|patch|cvss\s*[:v]?|python|php|java|node(?:\.?js)?|"
                         r"kernel|linux|ios|android|windows|os\s*x|macos|android|perl|ruby|go|rust|gcc|openssl)\s*$", re.I)


# v4e (after review of CVE-2016-6985, set 3): lines that are only a CVSS metric value ("Required", "Complete",
# "Partial", "Network") in a run within two lines of a CVSS line, whose labels were removed upstream.
VAL_LINE = re.compile(rf"[ \t]*(?:{VALUE})[ \t]*", re.I)
CVSS_LINE = re.compile(r"cvss", re.I)


# v4f (2026-10-11, "one more masking pass" after the v7 audit): score forms the v7 audit still found, and mangled
# partial vectors (empty values, doubled slashes, bare C/I/A keys, three metrics only).
_NN = r"(?P<n>(?:10[.,]0|\d[.,]\d)(?!\d|[.,]\d))"
SCORE_FORMS2 = [
    re.compile(r"\bcvss_?v?[234](?:[._]?[01])?(?:_?(?:base_?)?score)?\s*[\"']?\s*[:=]\s*[\"']?\s*" + _NN, re.I),  # cvss_v3 : 7.5
    re.compile(r"\bscored\s+(?:it|this|that|them)\s+(?:as\s+)?(?:an?\s+)?" + _NN, re.I),                         # scored this 5.3
    re.compile(r"\b(?:NVD|NIST|CVE\.org|MITRE)(?:\s*/\s*(?:NVD|NIST|CVE\.org|MITRE))?\s*[:(]?\s*" + _NN +
               r"(?!\s*(?:data|feeds?|api|json|schema|format|mirror))", re.I),                                         # (NIST 7.1, CVE.org 7.8)
    re.compile(r"\bscores?\s+(?:rises|drops|goes\s+(?:up|down)|increases|decreases|falls|becomes|changes|moves|jumps)\s+to\s+(?:an?\s+)?" + _NN, re.I),
    re.compile(r"(?:得分|评分|分数|分值)\s*[：:]?\s*" + _NN),                                                          # 基础得分：7.8
]
ARROW = re.compile(r"(?:→|->)\s*" + _NN)                                                                         # Update CVSS ... -> 10.0
LOOSE_VEC = re.compile(r"(?:CVSS[\w.#]*\s*[:#]?\s*/?)?\(?AV:[A-Z]?(?![A-Za-z])(?:\s*/+\s*(?:AC|PR|Au|UI|S|C|I|A|AT|VC|VI|VA|SC|SI|SA)(?::[A-Z]?)?(?![A-Za-z])){2,}\)?")


# ---------------------------------------------------------------------------------------------------------------------
# Zones: where each rule family can match
# ---------------------------------------------------------------------------------------------------------------------
FULL_SCAN_MAX = 0          # texts up to this length are scanned whole (measured: zoning pays even on short texts)
ZONE_MARGIN = 256          # characters a zone scan may read past its zone (look-ahead and match tails); a match that
                           # could reach past it sends the whole text to the full-text path
FULL = None                # zones=None means: scan the whole text

AV_TRIGGER = re.compile(r"A[ \t]*V\s*:")                       # every vector form (VEC, LOOSE_VEC) contains this
SCORE_WORDS = ("cvss", "scor", "sever", "rating", "rated", "rates", "nvd", "nist", "cve.org", "mitre", "av:",
               "得分", "评分", "分数", "分值")
SEV_WORDS = ("critical", "high", "medium", "moderate", "low", "none")
LABEL_WORDS = ("vector", "complexity", "requirements", "privileges", "authentication", "interaction", "scope",
               "confidentiality", "integrity", "availability", "automatable")
DECIMAL = re.compile(r"\d[.,]\d")
CVSS_ANY = re.compile(r"CVSS", re.I)
CVSS_ANY_2 = fastre.exact(CVSS_ANY)
CVSS_IN = fastre.Search(CVSS_ANY)
CASEFOLD_ODD = ("\u017f", "\u212a")  # long s and Kelvin sign: equal to s/k under re.I but not under str.lower()


class _Fallback(Exception):
    """a zone scan could not be shown to equal the full-text scan; the caller masks this text on the full path"""


def _finds(low, words):
    for w in words:
        j = low.find(w)
        while j >= 0:
            yield j, j + len(w)
            j = low.find(w, j + 1)


def _merge(points, back, fwd, n):
    """merged [lo, hi) zones around trigger spans; zones closer than ZONE_MARGIN are joined (one scan covers both)"""
    zs = []
    for s, e in sorted(points):
        lo, hi = max(0, s - back), min(n, e + fwd)
        if zs and lo <= zs[-1][1] + ZONE_MARGIN:
            if hi > zs[-1][1]:
                zs[-1][1] = hi
        else:
            zs.append([lo, hi])
    return zs


_alt = lambda words: "|".join(re.escape(w) for w in words)
# the same triggers as regular expressions, run by RE2 on long texts. re.I folds at least everything str.lower() folds
# (checked on every code point), so these zones contain the str.find zones of the short-text path
AV_TRIG = fastre.exact(AV_TRIGGER)
SCORE_TRIG = fastre.exact(re.compile(_alt(SCORE_WORDS), re.I))
SEVDEC_TRIG = fastre.exact(re.compile(r"(?:" + _alt(SEV_WORDS) + r").{0,24}?\d[.,]\d|\d[.,]\d.{0,24}?(?:" + _alt(SEV_WORDS) + ")",
                                      re.I | re.S))
LABEL_TRIG = fastre.exact(re.compile(_alt(LABEL_WORDS), re.I))
CVSS_TRIG = fastre.exact(re.compile("cvss", re.I))
_RE2_ZONES = None not in (AV_TRIG, CVSS_TRIG, SCORE_TRIG, SEVDEC_TRIG, LABEL_TRIG)


def _trig_spans(rx2, text):
    return [(m.start(), m.end()) for m in rx2.finditer(text)]


class Zones:
    """trigger zones of one text, per rule family"""

    def __init__(self, text, low):
        n = len(text)
        if _RE2_ZONES and n >= fastre.LONG:
            self.vec = _merge(_trig_spans(AV_TRIG, text) + _trig_spans(CVSS_TRIG, text), 64, 64, n)
            # score rules start at most a few dozen characters before their trigger; ARROW needs CVSS/AV: within 120 before
            self.score = _merge(_trig_spans(SCORE_TRIG, text) + _trig_spans(SEVDEC_TRIG, text), 96, 224, n)
            self.cell = _merge(_trig_spans(LABEL_TRIG, text), 64, 64, n)
            return
        self.vec = _merge([(m.start(), m.end()) for m in AV_TRIGGER.finditer(text)] + list(_finds(low, ("cvss",))), 64, 64, n)
        sev_dec = []
        for m in DECIMAL.finditer(text):
            near = low[max(0, m.start() - 24):m.end() + 24]
            if any(w in near for w in SEV_WORDS):
                sev_dec.append((m.start(), m.end()))
        # score rules start at most a few dozen characters before their trigger; ARROW needs CVSS/AV: within 120 before
        self.score = _merge(list(_finds(low, SCORE_WORDS)) + sev_dec, 96, 224, n)
        self.cell = _merge(list(_finds(low, LABEL_WORDS)), 64, 64, n)


def _scan(rx, text, zones):
    """rx.finditer(text) restricted to matches starting inside zones -- the same matches as the full-text scan when every
    match starts inside a zone"""
    if zones is FULL:
        yield from rx.finditer(text)
        return
    n, last = len(text), 0
    for lo, hi in zones:
        pos = max(lo, last)
        if pos >= hi:
            continue
        end = min(n, hi + ZONE_MARGIN)
        for m in rx.finditer(text, pos, end):
            if m.start() >= hi:
                break
            if end < n and m.end() > end - 64:     # the match or its look-ahead may have been cut by the margin
                raise _Fallback
            last = m.end()
            yield m


def _win(rx, text, lo, hi):
    """matches of rx lying inside [lo, hi). The text is not truncated at hi (v4e: a cut-off there hid the look-ahead that
    rejects longer version numbers, so "2.4" of "ppp 2.4.2" was masked); the search reads at most 64 characters past hi"""
    for m in rx.finditer(text, lo, min(len(text), hi + 64)):
        if m.end() > hi:
            return
        yield m


# ---------------------------------------------------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------------------------------------------------
def _norm_label(s):
    s = re.sub(r"\s+", " ", s.lower())
    return s.replace(" impact", "")


def _vectors(text, zones, spans, counts):
    """vector strings with >= 4 metric pairs (malformed and truncated included), and a score printed right beside one"""
    for m in _scan(VEC, text, zones):
        if m.group(0).count(":") < 4:
            continue
        spans.append((m.start(), m.end(), "[CVSS vector masked]")); counts["vector"] += 1
        n = next(_win(NUM, text, m.end(), m.end() + AFTER_VEC), None)  # "<vector> (6.5)", "<vector> = 9.9"
        if n and "version" not in text[m.end():n.start()].lower():
            spans.append((n.start(), n.end(), "[masked]")); counts["score"] += 1
        for n in _win(NUM, text, max(0, m.start() - AFTER_VEC), m.start()):  # "9.8 <vector>", "MEDIUM (5.8) | <vector>"
            if not (n.group(0) in VERSIONS and VERSION_BEFORE.search(text[max(0, n.start() - 8):n.start()])) \
                    and "version" not in text[n.end():m.start()].lower():
                spans.append((n.start(), n.end(), "[masked]")); counts["score"] += 1


def _tables(text, zones, spans, counts):
    """metric values where >= MIN_LABELS distinct metric labels with values sit within WINDOW characters"""
    cells = list(_scan(CELL, text, zones))
    pos_ = [c.start() for c in cells]
    labs = [_norm_label(c.group("label")) for c in cells]
    for i, m in enumerate(cells):
        lo, hi = bisect.bisect_left(pos_, m.start() - WINDOW), bisect.bisect_right(pos_, m.start() + WINDOW)
        if len(set(labs[lo:hi])) >= MIN_LABELS:
            base = m.start("vals")
            for v in ONE_VAL.finditer(m.group("vals")):
                spans.append((base + v.start(), base + v.end(), "[masked]")); counts["table_value"] += 1


def _anchored_scores(text, low, zones, spans, counts):
    """up to three numbers within SCORE_WIN characters after a CVSS/score anchor (versions excepted), or a whole-number
    score right after it; bare "score"/"severity" anchors count only within NEAR_CVSS characters of a CVSS mention"""
    rx = CVSS_ANY_2 if CVSS_ANY_2 is not None and len(text) >= fastre.LONG else CVSS_ANY
    cvss_pos = [m.start() for m in rx.finditer(text)]
    for a in _scan(ANCHOR, text, zones):
        w = a.group(0).lower()
        if w in ("score", "scores", "severity"):
            i = bisect.bisect_left(cvss_pos, a.start() - NEAR_CVSS)
            if not (i < len(cvss_pos) and cvss_pos[i] <= a.end() + NEAR_CVSS):
                m = SEV_NUM.match(text, a.end())  # ... or as "Severity Medium (5.7)" / "Severity: 7.5"
                if w == "severity" and m:
                    spans.append((m.start("n"), m.end("n"), "[masked]")); counts["score"] += 1
                continue
        k = 0
        for n in _win(NUM, text, a.end(), a.end() + SCORE_WIN):
            if n.group(0) in VERSIONS and VERSION_BEFORE.search(text[max(0, n.start() - 8):n.start()]):
                continue  # "CVSS v3.1" inside the window is a version, not a score ("CVSS 4.9" is a score)
            spans.append((n.start(), n.end(), "[masked]")); counts["score"] += 1
            k += 1
            if k >= 3:
                break
        if k == 0:
            m = (INT_SUB if "sub" in w else INT_AFTER).match(text, a.end())
            if m:
                spans.append((m.start("n"), m.end("n"), "[masked]")); counts["score"] += 1


def _score_forms(text, zones, spans, counts):
    """written score forms: "Scores: 8.0 (High)", "scored it as a 9.8", "Critical (9.4)", "8.0 (High)", score ranges"""
    for m in _scan(SCORE_FORMS, text, zones):
        for g in ("n", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9"):
            if m.group(g):
                spans.append((m.start(g), m.end(g), "[masked]")); counts["score"] += 1
        for g in ("s", "s2"):
            if m.group(g):
                spans.append((m.start(g), m.end(g), "[masked]")); counts["severity"] += 1
    for m in _scan(SEV_LABEL, text, zones):  # "Severity ⏎ High ⏎ CVSS overall score"
        if re.search(r"cvss", text[max(0, m.start() - 80):m.end() + 80], re.I):
            spans.append((m.start("s"), m.end("s"), "[masked]")); counts["severity"] += 1


def _severity_beside_scores(text, spans, counts):
    """a severity word right after (within SEV_WIN, no word between) or right before a masked score"""
    for s0, e0, rep in list(spans):
        if rep != "[masked]":
            continue
        m = next(_win(SEV, text, e0, e0 + SEV_WIN), None)
        if m and not re.search(r"[A-Za-z]{3,}", text[e0:m.start()].replace("[masked]", "")):
            spans.append((m.start(), m.end(), "[masked]")); counts["severity"] += 1
        m = SEV_BEFORE.search(text, max(0, s0 - SEV_WIN), s0)
        if m:
            spans.append((m.start("s"), m.end("s"), "[masked]")); counts["severity"] += 1


def _labeled_severity_and_columns(text, zones, spans, counts):
    """severity after a CVSS severity label ("CVSS v3 Severity: High", "baseSeverity": "MEDIUM"), and score columns
    under a CVSS score header ("CVSS Score ... 7.5 High", Jira {color}7.5{color})"""
    for m in _scan(SEV_ANCHOR, text, zones):
        spans.append((m.start("s"), m.end("s"), "[masked]")); counts["severity"] += 1
    for m in _scan(TABLE_HDR, text, zones):
        for n in _win(COL_NUM, text, m.end(), m.end() + TABLE_WIN):
            if not COL_VERSION.search(text[max(0, n.start() - 14):n.start()]):
                spans.append((n.start(), n.end(), "[masked]")); counts["score"] += 1


def value_runs(text):
    """orphan metric-value lines ("Required", "Complete" x3) in a run within two lines of a CVSS line (v4e)"""
    lines, pos = [], 0
    for ln in text.split("\n"):
        lines.append((pos, pos + len(ln), ln)); pos += len(ln) + 1
    isval = [bool(VAL_LINE.fullmatch(l)) for _, _, l in lines]
    iscv = [bool(CVSS_LINE.search(l)) for _, _, l in lines]
    out, i = [], 0
    while i < len(lines):
        if not isval[i]:
            i += 1; continue
        j = i
        while j + 1 < len(lines) and isval[j + 1]:
            j += 1
        if any(iscv[k] for k in range(max(0, i - 2), min(len(lines), j + 3))):
            for k in range(i, j + 1):
                s0, e0, l = lines[k]
                st = len(l) - len(l.lstrip())
                out.append((s0 + st, s0 + len(l.rstrip())))
        i = j + 1
    return out


def more_forms(text, score_zones=FULL, vec_zones=FULL):
    """v4f forms: (start, end, replacement, kind) for "cvss_v3 : 7.5", "scored this 5.3", "NIST 7.1", "score rises to
    6.5", Chinese score fields, "<vector> -> 9.0", and loose partial vectors"""
    out = []
    for rx in SCORE_FORMS2:
        for m in _scan(rx, text, score_zones):
            out.append((m.start("n"), m.end("n"), "[masked]", "score"))
    for m in _scan(ARROW, text, score_zones):
        if re.search(r"cvss|AV:[A-Z]", text[max(0, m.start() - 120):m.start()], re.I):
            out.append((m.start("n"), m.end("n"), "[masked]", "score"))
    for m in _scan(LOOSE_VEC, text, vec_zones):
        out.append((m.start(), m.end(), "[CVSS vector masked]", "vector"))
    return out


def sev_adjacent(text, zones=FULL):
    """v4d: (start, end, kind, rule) for a 0-10 decimal next to a severity word (A: "High 8.2", B: "6.7 Medium") or after
    "score" (C: "(Score 6.5)"); version numbers, EPSS and 0.0-1.0 scores (reCAPTCHA, code) excepted"""
    out = []
    for rule, rx in (("A", ADJ_A), ("B", ADJ_B), ("C", ADJ_C)):
        for m in _scan(rx, text, zones):
            if ADJ_VERSION.search(text[max(0, m.start("n") - 12):m.start("n")]):
                continue
            if rx is ADJ_C and (re.search(r"epss", text[max(0, m.start() - 12):m.start()], re.I)
                                or float(m.group("n").replace(",", ".")) <= 1.0):
                continue
            out.append((m.start("n"), m.end("n"), "score", rule))
            if rx is not ADJ_C:
                out.append((m.start("s"), m.end("s"), "severity", rule))
    return out


# ---------------------------------------------------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------------------------------------------------
def _spans(text, low, z, adjacent):
    counts = {"vector": 0, "table_value": 0, "score": 0, "severity": 0}
    spans = []
    _vectors(text, z.vec if z else FULL, spans, counts)
    _tables(text, z.cell if z else FULL, spans, counts)
    _anchored_scores(text, low, z.score if z else FULL, spans, counts)
    _score_forms(text, z.score if z else FULL, spans, counts)
    _severity_beside_scores(text, spans, counts)
    _labeled_severity_and_columns(text, z.score if z else FULL, spans, counts)
    if CVSS_IN(text):  # value runs need a CVSS line
        for s0, e0 in value_runs(text):
            spans.append((s0, e0, "[masked]")); counts["table_value"] += 1
    for s0, e0, rep, kind in more_forms(text, z.score if z else FULL, z.vec if z else FULL):
        spans.append((s0, e0, rep)); counts[kind] += 1
    if adjacent:
        for s0, e0, kind, _ in sev_adjacent(text, z.score if z else FULL):
            spans.append((s0, e0, "[masked]")); counts[kind] += 1
    return sorted(set(spans)), counts


def mask_spans(text, adjacent=True):
    """(sorted spans [(start, end, replacement)], counts). adjacent=False leaves out the v4d rule (for measuring)."""
    low = text.lower()
    if len(text) <= FULL_SCAN_MAX or len(low) != len(text) or any(c in text for c in CASEFOLD_ODD):
        return _spans(text, low, None, adjacent)
    try:
        return _spans(text, low, Zones(text, low), adjacent)
    except _Fallback:
        return _spans(text, low, None, adjacent)


def mask(text):
    """(masked_text, counts)"""
    spans, counts = mask_spans(text)
    if not spans:
        return text, counts
    out, pos = [], 0
    for s, e, rep in spans:
        if s < pos:  # inside an already-masked vector
            continue
        out.append(text[pos:s]); out.append(rep); pos = e
    out.append(text[pos:])
    return "".join(out), counts


if __name__ == "__main__":
    tests = [
        "Red Hat: CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N\n\nNVD: CVSS:3.1 / AV:N / AC:L / PR:H / UI:R / S:C / C:L / I:L / A:N",
        "Attack Vector\n\nNetwork\n\nNetwork\n\nNetwork\n\nAttack Complexity\n\nLow\n\nLow\n\nLow\n\nPrivileges Required\n\nHigh\n\nHigh\n\nHigh",
        "Severity Medium (5.7) Attack vector Network Attack complexity Low Privileges required Low User interaction Required Scope Unchanged",
        "User Interaction : Required (the target must open the malicious archive)\n\nAttack Vector : Local\n\nComplexity : Low",
        "The flaw allows local users with high privileges to escalate; the scope changed in version 2. Network access is required.",
        "(AV:N/AC:L/Au:N/C:P/I:P/A:P)",
        "CVSS v3.1 Score : 8.1 - High",
        "Base Score\n\n6.5\n\n4.8\n\n6.5\n\nAttack Vector",
        "CVSS v4.0: 5,1 (Medium)\n\nCVSS:4.0/AV:N/AC:/AT:N/PR:L/UI:P/VC:L/VI:L/",
        "Vector: CVSS:4.0/AV:L/AC:H/AT/PR:L/UI:A/VC:H/VI:H/VA:H/S",
        "Severity Medium (5.7) and EPSS score 0.92; fixed in version 2.4.1",
        "Severity: High. This affects plugin version 3.1 and earlier.",
        "CVSS 3.1 base score 9.8 (Critical)",
        "Risks\n\nCVSS 4.3\n\nAs immediate action",
        "CVE-2011-3389 CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N 4.3 CVE-2011-3516",
        "estimated CVSS of CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.6 Critical). When",
        '"scores": [ { "cvss_v3": { "baseScore": 5.0, "baseSeverity": "MEDIUM"',
        '"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1" }, "products": [ "x" ]',
        "CVSS scores for CVE-2016-5625\n\nCVSS v3.1 : 7 HIGH\n\nAttack Vector",
        "CVE-2005-2102 - CVSS 5\n\nCVE-2005-2102\n\nPublished",
        "CVSS v2 : 5 MEDIUM  Access Vector",
        "Authentication: None  Impact sub-score - 10  Confidentiality Impact: Complete",
        "CVSS v3.0 Base Score 8.8 | High | CVSS:3.0/AV:N",
        "Type/Severity\n\nSecurity Advisory: Important\n\nA Common Vulnerability Scoring System (CVSS) base score is available",
        '"baseScore": 5.0, "baseSeverity": "MEDIUM", "vectorString"',
        "Version 5.2 fixes the issue. The CVSS score was revised in 2021.",
        "CWE-352 Severity Medium (5.7) Attack vector Network",
        "Score: MEDIUM (5.8) | CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "Base 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "with allow_url_fopen disabled. CVSS 4.9 | May 22nd, 2024",
        "nvd.nist.gov/vuln-metrics/cvss/v3-calculator?vector=AV:L/AC:L/PR:N/U I:R/S:U/C:H/I:H/A:H&version=3.1",
        "Red Hat: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H NVD: AV:N/AC:M/Au:N/C:N/I:P/A:N For open source",
        "calculator/3.0#CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S..., website last accessed",
        "CVSS:3.0/AV:N/AC:M/PR:N/UI:R/S:U/C:P/I:P/A:P Credit: Preethi",
        "Score: 9.8 An issue was discovered. CVE Numbers and Scores: 8.0 (High) 9.1 (Critical)",
        "and scored it as a 9.8. updated the severity from Critical (9.4) to Medium (5.3).",
        "The CVSS base scores for theses vulnerabilities range from 6.4 to 7.8 UNQUOTED",
        "libuser before 0.57.1 and CVE-2011-0002 7.6 CVSS:2.0/AV:L/AC:L/Au:N/C:P/I:P/A:P",
        "Severity\nHigh\nCVSS overall score\n7.5 / 10",
        "Fixed in version 2.3.1 (High priority) and build 1.2 (Low)",
        "Splunk rates this vulnerability as a 4.9, Medium, with a CVSSv3.1 vector of CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N.",
        "CVE score is 9.8, so can we expect a fix. Severity Rating: 9.4 critical. a score of 7.5 was assigned",
        "Hence, Splunk scored the vulnerability as 3.0 with a CVSS vector. CVSS Severity from NVD High 2 View. CVSS v3 Rating: High Vector:",
        "Product CVE Owner CVSS Score CWE XWiki Lorenzo Anastasi 7.5 High CWE-79 and Windows 8.1 support",
        "*CVSS Score:* {color:#FF0000}{color} (overall), {color:#FF0000}7.5{color} ...",
        "CVSS Scores: Against dhclient, the ISC DHCP client: 7.4 Against dhcpd, the ISC DHCP server: 7.4",
    ]
    for t in tests:
        print(repr(mask(t)))
