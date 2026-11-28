"""CVSS scrub rules of the reference-section builder (2026-10-25, one module; the rules are older -- see each list).
RULES, applied in order, each replaced by a space:
  STRIP_RULES  strip_cvss.py's five description rules (2026-09-27): Oracle base-score phrases, labeled vectors, CVSS:x.y vector
               strings, bare v3 vectors, CVSS score phrases
  SCORE_RULES  the builder's CVSS score / label phrases (rev 2-9)
  harness/cvss_leak.py EXTRA_RULES (2026-09-27): bare vectors of 3+ metric pairs, scores near "CVSS", "base score N"
GATES: one per rule, a text test that must pass for the rule to be able to match (the builder skips the rule otherwise):
  ("ci", literals) every literal in the lower-cased text; ("cs", literal) literal in the text; ("rx", regex) regex found in the text."""
import re

from harness import cvss_leak

STRIP_RULES = [  # applied in order (strip_cvss.py, 2026-09-27)
 ("oracle_base_score", re.compile(r"CVSS\s*3\.[01]\s*Base\s*Score\s*[0-9]{1,2}\.[0-9]\s*(\([^)]*\))?\.?", re.I)),
 ("cvss_vector_label", re.compile(r"CVSS\s*Vector\s*:?\s*\(?\s*CVSS:[34]\.[01]/[A-Z:/]+\)?\.?", re.I)),
 ("cvss_vector_string", re.compile(r"\(?CVSS:[234]\.[01]/(?:[A-Z]{1,3}:[A-Z]/?)+\)?")),
 ("bare_v3_vector", re.compile(r"\(?\bAV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NRPA]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]\)?")),
 ("cvss_score_phrase", re.compile(r"\bCVSS\s*(?:v?[234](?:\.[01])?)?\s*(?:base\s*)?score\s*(?:of|is|:|=)?\s*[0-9]{1,2}\.[0-9]\b(?:\s*\((?:critical|high|medium|low)\))?", re.I)),
]
SCORE_RULES = [re.compile(r"CVSS[^.\n]{0,80}?\b\d{1,2}\.\d\b", re.I),
               re.compile(r"\bCVSS(?:v?[234](?:\.[01])?)?\s*(?:base\s*)?(?:score|vector|rating)s?\b", re.I)]
RULES = [rx for _, rx in STRIP_RULES] + SCORE_RULES + cvss_leak.EXTRA_RULES
GATES = [("ci", ("cvss",)), ("ci", ("cvss",)), ("cs", "CVSS:"), ("cs", "AV:"), ("ci", ("cvss",)),   # STRIP_RULES
         ("ci", ("cvss",)), ("ci", ("cvss",)),                                                    # SCORE_RULES
         ("rx", re.compile(r"[A-Za-z]\s*:\s*[A-Z]{1,2}\s*/")), ("ci", ("cvss",)), ("ci", ("base", "score"))]  # cvss_leak
assert len(GATES) == len(RULES) == 10
assert [bool(rx.flags & re.I) for rx in RULES] == [g[0] == "ci" for g in GATES], "a gate's kind must match its rule's case flag"
