"""Exact RE2 equivalents of Python regular expressions, for long texts (2026-10-12).

Python's re costs ~20-35 ns per character per scan; RE2 (google-re2) scans long texts with few matches at ~2-3 ns per
character, but costs ~12 us per call and is slower than re when matches are dense -- so it is used only for searches over
long texts with rare matches (measured 2026-10-12; results/teacher-store-prod-20261012/README.txt).

exact(rx) translates a compiled Python pattern into an RE2 pattern that matches exactly the same strings, or returns None
when no exact translation exists. Exactness rests on facts checked on every Unicode code point (2026-10-12):
  \\d  == \\p{Nd}
  \\s  == the 29 characters for which str.isspace() is true (emitted explicitly)
  \\w  == str.isalnum() or "_" (emitted as explicit code-point ranges: RE2's own \\p{L}\\p{N} differ at 622 newer points)
  re.I folds each ASCII letter exactly as RE2 (?i) does, except that Python also folds U+0130 and U+0131 onto i
       (emitted explicitly); patterns with other cased non-ASCII letters under re.I are refused
  RE2 leftmost-first matching equals Python's for patterns without back-references, lookarounds or atomic groups.
Refused: word boundaries (RE2's \\b is ASCII-only), lookarounds, $ (Python's $ also matches before a final newline),
back-references, atomic/possessive groups, negated categories inside a class.
"""
import re
import sys

try:
    from re import _parser as _sre_parse, _constants as _C
except ImportError:  # Python < 3.11
    import sre_parse as _sre_parse, sre_constants as _C
try:
    import re2
except ImportError:  # the callers fall back to Python's re
    re2 = None


def _ranges(pred):
    out, start, prev = [], None, None
    for i in range(sys.maxunicode + 1):
        if 0xD800 <= i <= 0xDFFF:
            ok = False
        else:
            ok = pred(chr(i))
        if ok and start is None:
            start = i
        if not ok and start is not None:
            out.append((start, i - 1)); start = None
    if start is not None:
        out.append((start, sys.maxunicode))
    return out


def _cls(ranges):
    return "".join(("\\x{%x}" % a) if a == b else ("\\x{%x}-\\x{%x}" % (a, b)) for a, b in ranges)


_SPACE = None
_WORD = None


def _classes():
    global _SPACE, _WORD
    if _SPACE is None:
        _SPACE = _cls(_ranges(str.isspace))
        _WORD = _cls(_ranges(lambda c: c.isalnum() or c == "_"))
    return _SPACE, _WORD


class _Refuse(Exception):
    pass


def _lit(code, icase):
    c = chr(code)
    if icase and c.isalpha():
        if not c.isascii():
            if c.lower() != c.upper():
                raise _Refuse("cased non-ASCII letter under re.I")
        elif c in "iI":
            return "[iI\\x{130}\\x{131}]"
    if c.isalnum() and c.isascii():
        return c
    return "\\x{%x}" % code


def _in(items, icase):
    space, word = _classes()
    neg, parts = False, []
    for op, av in items:
        if op is _C.NEGATE:
            neg = True
        elif op is _C.LITERAL:
            c = chr(av)
            if icase and c.isalpha() and not c.isascii() and c.lower() != c.upper():
                raise _Refuse("cased non-ASCII letter in a class under re.I")
            parts.append("\\x{%x}" % av)
            if icase and c in "iI":
                parts.append("\\x{130}\\x{131}")
        elif op is _C.RANGE:
            lo, hi = av
            if icase and any(chr(x).isalpha() and not chr(x).isascii() and chr(x).lower() != chr(x).upper()
                             for x in range(lo, min(hi, 0x10FFFF) + 1) if hi - lo < 5000):
                raise _Refuse("cased non-ASCII range under re.I")
            if icase and hi - lo >= 5000:
                raise _Refuse("large range under re.I")
            parts.append("\\x{%x}-\\x{%x}" % (lo, hi))
            if icase and (lo <= ord("i") <= hi or lo <= ord("I") <= hi):
                parts.append("\\x{130}\\x{131}")
        elif op is _C.CATEGORY:
            if av is _C.CATEGORY_DIGIT:
                parts.append("\\p{Nd}")
            elif av is _C.CATEGORY_SPACE:
                parts.append(space)
            elif av is _C.CATEGORY_WORD:
                parts.append(word)
            else:
                raise _Refuse("negated category inside a class")
        else:
            raise _Refuse(f"class item {op}")
    if neg and icase:
        raise _Refuse("negated class under re.I")
    return "[" + ("^" if neg else "") + "".join(parts) + "]"


def _tr(seq, flags):
    icase, dotall, multi = bool(flags & re.I), bool(flags & re.S), bool(flags & re.M)
    out = []
    for op, av in seq:
        if op is _C.LITERAL:
            out.append(_lit(av, icase))
        elif op is _C.NOT_LITERAL:
            if icase and chr(av).isalpha():
                raise _Refuse("negated literal under re.I")
            out.append("[^\\x{%x}]" % av)
        elif op is _C.ANY:
            out.append("(?s:.)" if dotall else "[^\\n]")
        elif op is _C.IN:
            out.append(_in(av, icase))
        elif op is _C.BRANCH:
            out.append("(?:" + "|".join(_tr(b, flags) for b in av[1]) + ")")
        elif op is _C.SUBPATTERN:
            gid, add, rem, sub = av
            if add or rem:
                raise _Refuse("inline flags")
            out.append("(?:" + _tr(sub, flags) + ")")
        elif op in (_C.MAX_REPEAT, _C.MIN_REPEAT):
            lo, hi, sub = av
            hi_s = "" if hi is _C.MAXREPEAT else str(hi)
            q = "{%d,%s}" % (lo, hi_s) if not (lo == hi) else "{%d}" % lo
            if hi is not _C.MAXREPEAT and hi > 1000:
                raise _Refuse("repeat bound over RE2's limit")
            out.append("(?:" + _tr(sub, flags) + ")" + q + ("?" if op is _C.MIN_REPEAT else ""))
        elif op is _C.AT:
            if av is _C.AT_BEGINNING:
                out.append("(?m:^)" if multi else "^")
            elif av is _C.AT_BEGINNING_STRING:
                out.append("\\A")
            elif av is _C.AT_END and multi:
                out.append("(?m:$)")
            else:
                raise _Refuse(f"anchor {av}")
        elif op is _C.CATEGORY:
            out.append(_in([(op, av)], icase))
        else:
            raise _Refuse(f"{op}")
    return "".join(out)


def exact(rx):
    """an RE2 pattern matching exactly what the Python pattern rx matches, or None"""
    if re2 is None or not isinstance(rx.pattern, str):
        return None
    try:
        src = _tr(_sre_parse.parse(rx.pattern, rx.flags), rx.flags)
        if rx.flags & re.I:
            src = "(?i)" + src
        opt = re2.Options()
        opt.max_mem = 256 << 20  # bounded gaps (.{0,24}) need a larger DFA cache; the default spills to the slow engine
        opt.log_errors = False
        return re2.compile(src, opt)
    except (_Refuse, Exception):
        return None


LONG = 2048  # texts at least this long go to RE2 (its ~12 us call cost exceeds a Python scan on shorter ones)


class Search:
    """bool(rx.search(text)) with an exact RE2 equivalent for long texts"""

    def __init__(self, rx):
        self.rx, self.r2 = rx, exact(rx)

    def __call__(self, text):
        if self.r2 is not None and len(text) >= LONG:
            return self.r2.search(text) is not None
        return self.rx.search(text) is not None
