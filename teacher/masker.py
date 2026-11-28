"""Production masker for the teacher/student view (2026-10-25; 2026-10-25: heavy masking, option B --
the masker as one Rust call per text).

What is masked is defined in teacher/mask_vectors.py (patterns, trigger words, windows; rulings 2026-10-10/11) plus the residual
pass (leaks the independent scan found; RVSS masked, vendor severity labels stay):
  vector runs     KEY:VALUE metric runs the rules left readable (any case or spacing)      -> "[CVSS vector masked]"
  metric values   written-out metric values where >= 3 distinct labels lie within 1,500 characters -> "[masked]"
  score pairs     a decimal right after a masked score and "/" (PAIR below; 10.0, the scale, excepted) -> "[masked]"
Long texts (fastre.LONG characters or more) always take their trigger zones, found by the exact RE2 translations of the trigger
patterns (mask_vectors.Zones' long-text path); every other routing is mask_vectors.mask_spans'.

How it runs: the maskrs kernel (teacher/store/rust/maskrs) runs every pattern below on a Python-semantics regex engine, plus the
masker's driver, zone logic and residual pass, in one call per text. Each pattern is parsed by this interpreter's re parser and
handed to the engine as a node tree; every character set and every case-insensitive literal becomes a table read off this
interpreter's re module (the atom compiled with the pattern's flags and run over all code points), so the engine matches what
Python's re matches. Tables are cached under $NVDO_CACHE (default ~/.cache/nvdoracle) keyed by the patterns, the Python version
and the Unicode database version. Output equals masker r4 (2026-10-25 proof on 1,171,003 texts; teacher/README.md).

API: mask(text) -> (masked_text, counts); kernel(); key() -> the masker's identity (names the mask cache folder).
  python teacher/masker.py key       print key()
"""
import hashlib, json, os, pickle, re, sys, unicodedata
from re import _parser as P, _constants as C

import maskrs

from teacher import fastre
from teacher import mask_vectors as v1

TABLE_CACHE = os.path.join(os.environ.get("NVDO_CACHE", os.path.expanduser("~/.cache/nvdoracle")), "maskrs-tables")
# residual score pairs (masker r2 rule, 2026-10-25): "[masked]/6.9" -> the decimal is masked too
PAIR = re.compile(r"\[masked\][ \t]*/[ \t]*(?P<n>\d[.,]\d)(?![\d.,]\d|\d)")

PATTERNS = [("VEC", re.compile(f"{v1.VEC_V4}|{v1.VEC_V3}|{v1.VEC_V2}|{v1.VEC_LOOSE}")), ("CELL", v1.CELL), ("ONE_VAL", v1.ONE_VAL),
            ("ANCHOR", v1.ANCHOR), ("NUM", v1.NUM), ("INT_AFTER", v1.INT_AFTER), ("INT_SUB", v1.INT_SUB), ("SEV", v1.SEV),
            ("SEV_ANCHOR", v1.SEV_ANCHOR), ("SCORE_FORMS", v1.SCORE_FORMS), ("SEV_LABEL", v1.SEV_LABEL), ("SEV_BEFORE", v1.SEV_BEFORE),
            ("TABLE_HDR", v1.TABLE_HDR), ("COL_NUM", v1.COL_NUM), ("COL_VERSION", v1.COL_VERSION), ("VERSION_BEFORE", v1.VERSION_BEFORE),
            ("SEV_NUM", v1.SEV_NUM), ("ADJ_A", v1.ADJ_A), ("ADJ_B", v1.ADJ_B), ("ADJ_C", v1.ADJ_C), ("ADJ_VERSION", v1.ADJ_VERSION),
            ("VAL_LINE", v1.VAL_LINE), ("CVSS_LINE", v1.CVSS_LINE)] + \
           [(f"SCORE_FORMS2_{i}", rx) for i, rx in enumerate(v1.SCORE_FORMS2)] + \
           [("ARROW", v1.ARROW), ("LOOSE_VEC", v1.LOOSE_VEC), ("AV_TRIGGER", v1.AV_TRIGGER), ("DECIMAL", v1.DECIMAL), ("CVSS_ANY", v1.CVSS_ANY),
            ("SCORE_TRIG", re.compile(v1._alt(v1.SCORE_WORDS), re.I)),
            ("SEVDEC_TRIG", re.compile(r"(?:" + v1._alt(v1.SEV_WORDS) + r").{0,24}?\d[.,]\d|\d[.,]\d.{0,24}?(?:" + v1._alt(v1.SEV_WORDS) + ")", re.I | re.S)),
            ("LABEL_TRIG", re.compile(v1._alt(v1.LABEL_WORDS), re.I)), ("CVSS_TRIG", re.compile("cvss", re.I)),
            ("INL_LETTERS3", re.compile(r"[A-Za-z]{3,}")), ("INL_CVSS_I", re.compile(r"cvss", re.I)),
            ("INL_ARROW_CTX", re.compile(r"cvss|AV:[A-Z]", re.I)), ("INL_EPSS", re.compile(r"epss", re.I)), ("PAIR", PAIR)]
assert len(v1.SCORE_FORMS2) == 5
ALLOWED = re.I | re.S | re.U

ALL = "".join(map(chr, range(0x110000)))
def _ranges(idx):
    out, lo, prev = [], None, None
    for c in idx:
        if lo is None: lo = prev = c
        elif c == prev + 1: prev = c
        else: out.append((lo, prev)); lo = prev = c
    if lo is not None: out.append((lo, prev))
    return out

class _Tabs:
    def __init__(self, cache):
        self.ids, self.ranges, self.cache = {}, [], cache
    def get(self, key):
        if key not in self.ids:
            if key not in self.cache:
                kind, atom, flags = key
                if kind == "any":
                    r = [(0, 9), (11, 0x10FFFF)] if not flags & re.S else [(0, 0x10FFFF)]
                elif kind == "pred":
                    r = _ranges([c for c in range(0x110000) if getattr(chr(c), atom)()])
                else:
                    r = _ranges([m.start() for m in re.finditer(atom, ALL, flags)])
                self.cache[key] = r
            self.ids[key] = len(self.ranges); self.ranges.append(self.cache[key])
        return self.ids[key]

def _esc(c):
    return "\\U%08x" % c

_CAT = {"CATEGORY_DIGIT": r"\d", "CATEGORY_NOT_DIGIT": r"\D", "CATEGORY_SPACE": r"\s", "CATEGORY_NOT_SPACE": r"\S",
        "CATEGORY_WORD": r"\w", "CATEGORY_NOT_WORD": r"\W"}

def _conv(seq, flags, T, in_assert=False):
    fl = flags & re.I
    out = []
    for op, av in seq:
        o = str(op)
        if o == "LITERAL":
            out.append(["set", T.get(("re", _esc(av), fl))])
        elif o == "NOT_LITERAL":
            out.append(["set", T.get(("re", "[^" + _esc(av) + "]", fl))])
        elif o == "ANY":
            out.append(["set", T.get(("any", "", flags & re.S))])
        elif o == "IN":
            parts, neg = [], False
            for iop, iav in av:
                io = str(iop)
                if io == "NEGATE": neg = True
                elif io == "LITERAL": parts.append(_esc(iav))
                elif io == "RANGE": parts.append(_esc(iav[0]) + "-" + _esc(iav[1]))
                elif io == "CATEGORY": parts.append(_CAT[str(iav)])
                else: raise ValueError("class item " + io)
            out.append(["set", T.get(("re", "[" + ("^" if neg else "") + "".join(parts) + "]", fl))])
        elif o == "BRANCH":
            out.append(["branch", [_conv(a, flags, T, in_assert) for a in av[1]]])
        elif o in ("MAX_REPEAT", "MIN_REPEAT"):
            lo, hi, sub = av
            out.append(["rep", lo, -1 if hi == C.MAXREPEAT else hi, o == "MAX_REPEAT", _conv(sub, flags, T, in_assert)])
        elif o == "SUBPATTERN":
            gid, add, dele, sub = av
            if add or dele: raise ValueError("inline flags")
            if in_assert and gid is not None: raise ValueError("group inside a lookaround")
            out.append(["group", -1 if gid is None else gid, _conv(sub, flags, T, in_assert)])
        elif o == "AT":
            out.append(["at", str(av)])
        elif o in ("ASSERT", "ASSERT_NOT"):
            d, sub = av
            lo, hi = sub.getwidth()
            if d == -1 and lo != hi: raise ValueError("variable-width lookbehind")
            out.append(["assert", d, o == "ASSERT_NOT", lo, _conv(sub, flags, T, True)])
        else:
            raise ValueError("unsupported op " + o)
    return out

def _key():
    h = hashlib.sha256()
    for n, rx in PATTERNS:
        h.update(f"{n}\0{rx.pattern}\0{rx.flags}\n".encode())
    h.update(sys.version.encode()); h.update(unicodedata.unidata_version.encode())
    return h.hexdigest()[:16]

def build():
    os.makedirs(TABLE_CACHE, exist_ok=True)
    cf = os.path.join(TABLE_CACHE, f"tables-{_key()}.pkl")
    cache = pickle.load(open(cf, "rb")) if os.path.exists(cf) else {}
    n0 = len(cache)
    T = _Tabs(cache)
    progs = []
    for name, rx in PATTERNS:
        if rx.flags & ~ALLOWED: raise ValueError(f"{name}: flags {rx.flags}")
        p = P.parse(rx.pattern, rx.flags & ~re.U)
        progs.append({"name": name, "seq": _conv(p, rx.flags, T), "ngroups": rx.groups, "names": dict(rx.groupindex)})
    w = T.get(("re", r"\w", 0)); pysp = T.get(("pred", "isspace", 0)); dtab = T.get(("re", r"\d", 0))
    if len(cache) != n0:
        pickle.dump(cache, open(cf + ".tmp", "wb")); os.replace(cf + ".tmp", cf)
    lower = [(c, chr(c).lower()) for c in range(0x110000) if chr(c).lower() != chr(c)]
    dec = [(c, unicodedata.decimal(chr(c))) for lo, hi in T.ranges[dtab] for c in range(lo, hi + 1)]
    cfg = {"score_words": list(v1.SCORE_WORDS), "sev_words": list(v1.SEV_WORDS), "label_words": list(v1.LABEL_WORDS),
           "versions": sorted(v1.VERSIONS), "casefold_odd": list(v1.CASEFOLD_ODD), "long": fastre.LONG, "full_scan_max": v1.FULL_SCAN_MAX,
           "zone_margin": v1.ZONE_MARGIN, "score_win": v1.SCORE_WIN, "near_cvss": v1.NEAR_CVSS, "after_vec": v1.AFTER_VEC,
           "sev_win": v1.SEV_WIN, "table_win": v1.TABLE_WIN, "window": v1.WINDOW, "min_labels": v1.MIN_LABELS}
    assert all(len(c) == 1 for c in v1.CASEFOLD_ODD)
    # the long-text triggers exactly as the production masker runs them (RE2 patterns from fastre.exact), for the regex crate
    re2 = [v1.AV_TRIG.pattern, v1.CVSS_TRIG.pattern, v1.SCORE_TRIG.pattern, v1.SEVDEC_TRIG.pattern, v1.LABEL_TRIG.pattern, v1.CVSS_ANY_2.pattern]
    assert v1._RE2_ZONES and v1.CVSS_ANY_2 is not None and v1.CVSS_IN.r2 is not None and v1.CVSS_IN.r2.pattern == v1.CVSS_ANY_2.pattern
    return maskrs.Kernel(json.dumps(progs), T.ranges, w, pysp, dtab, lower, dec, json.dumps(cfg), re2)

K = None
def kernel():
    global K
    if K is None:
        K = build()
    return K

KINDS = ("vector", "table_value", "score", "severity")
def mask(text):
    s, c, _ = kernel().mask(text)
    return s, dict(zip(KINDS, c))

def so_path():
    """the compiled extension (maskrs.__file__ is the package __init__.py maturin writes)"""
    import glob
    return sorted(glob.glob(os.path.join(os.path.dirname(maskrs.__file__), "maskrs*.so")))[0]


def key():
    """sha256[:8] over everything that decides the masked output: this module, the rules module, fastre (the RE2 trigger
    translations) and the kernel binary"""
    h = hashlib.sha256()
    for p in (os.path.abspath(__file__), v1.__file__, fastre.__file__, so_path()):
        with open(p, "rb") as f:
            h.update(f.read())
    return h.hexdigest()[:8]


if __name__ == "__main__":
    if sys.argv[1:] == ["key"]:
        print(key())
    else:
        sys.exit("usage: python teacher/masker.py key")
