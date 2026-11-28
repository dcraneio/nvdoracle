//! leakscan (2026-10-25): kernels for the merged teacher leak audit.
//! Python-re-exact (character tables come from the running Python, built by leakscan_py.py):
//!   strip_noise(t)  == leak_audit.strip_noise: NOISE.sub(" ") then VER.sub("CVSS ") then drop "[masked]", "[CVSS vector masked]"
//!   ctx_search(t) / ctx_find(t)  == CTX.search / [(m.start(), m.end()) for m in CTX.finditer(t)]   (char offsets)
//!   lab_find(t)     == [(m.start(1), m.end(1)) for m in LAB.finditer(t)]
//! Each pattern is matched by hand-written code that follows sre's leftmost, first-alternative, greedy-with-backtracking
//! order; the places where backtracking cannot change the result rely on table disjointness that leakscan_py.py asserts.
//! RE2-semantics (DuckDB regexp_matches; patterns given with \s already spelled [\t\n\f\r ]):
//!   strong(t) -> (bitmask of matching strong patterns, "ac:" snippets of the whitespace-free lower-cased text,
//!                 4-char strings at the first ASCII digit within 40 non-digit non-newline chars after a score anchor)
use pyo3::prelude::*;
use aho_corasick::AhoCorasick;
use regex::{Regex, RegexSet};
use std::collections::HashMap;

struct Bits(Vec<u64>, u128);
impl Bits {
    fn new(r: &[(u32, u32)]) -> PyResult<Bits> {
        let mut v = vec![0u64; 0x110000 / 64];
        for &(lo, hi) in r {
            if lo > hi || hi >= 0x110000 {
                return Err(pyo3::exceptions::PyValueError::new_err("bad range"));
            }
            for c in lo..=hi {
                v[(c >> 6) as usize] |= 1u64 << (c & 63);
            }
        }
        let a = (v[0] as u128) | ((v[1] as u128) << 64);
        Ok(Bits(v, a))
    }
    fn union(bs: &[&Bits]) -> Bits {
        let mut v = vec![0u64; 0x110000 / 64];
        for b in bs {
            for (x, y) in v.iter_mut().zip(b.0.iter()) {
                *x |= *y;
            }
        }
        let a = (v[0] as u128) | ((v[1] as u128) << 64);
        Bits(v, a)
    }
    #[inline]
    fn has(&self, c: char) -> bool {
        let c = c as u32;
        if c < 128 {
            (self.1 >> c) & 1 == 1
        } else {
            (self.0[(c >> 6) as usize] >> (c & 63)) & 1 == 1
        }
    }
}

const BIG: usize = usize::MAX;

#[pyclass(frozen)]
struct Kernel {
    d: Bits,
    w: Bits,
    s: Bits,
    lit: Vec<Bits>,
    az: Bits,
    colv: Bits,
    vs: Bits,
    d234: Bits,
    d01: Bits,
    sepc: Bits,
    ddot: Bits,
    strong: RegexSet,
    anchor: Regex,
    pysp: Bits,                    // str.isspace (str.split, t[i].isspace())
    lower: HashMap<char, String>,  // str.lower for every char whose lowercase differs
    lowers_to_ascii: Bits,         // non-ASCII chars whose str.lower() holds an ASCII char (the raw-byte label scan is exact without them)
    lab_first: Bits,               // first letters of LAB's group-1 words (re.I)
    labels: AhoCorasick,           // LABEL_WORDS, ASCII case-insensitive
}

const G1: [&[u8]; 11] = [b"attack vector", b"access vector", b"attack complexity", b"access complexity", b"privileges required",
    b"user interaction", b"scope", b"confidentiality", b"integrity", b"availability", b"authentication"];
const G2: [&[u8]; 14] = [b"network", b"adjacent", b"local", b"physical", b"low", b"high", b"none", b"required", b"unchanged",
    b"changed", b"partial", b"complete", b"single", b"multiple"];
const CTXW: [&[u8]; 3] = [b"cvss", b"score", b"severity"];
const SEVWS: [&[u8]; 5] = [b"critical", b"high", b"medium", b"moderate", b"low"];
const LABEL_WORDS: [&str; 11] = ["attack vector", "access vector", "attack complexity", "access complexity", "privileges required",
    "user interaction", "scope", "confidentiality", "integrity", "availability", "authentication"];
const VMASK: [char; 20] = ['[', 'C', 'V', 'S', 'S', ' ', 'v', 'e', 'c', 't', 'o', 'r', ' ', 'm', 'a', 's', 'k', 'e', 'd', ']'];

fn find_seq(h: &[char], n: &[char], from: usize) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    (from..=h.len() - n.len()).find(|&i| h[i..i + n.len()] == *n)
}
fn s_of(c: &[char]) -> String {
    c.iter().collect()
}
fn s_nl(c: &[char]) -> String {
    c.iter().map(|&x| if x == '\n' { ' ' } else { x }).collect()
}
fn sl(c: &[char], a: usize, b: usize) -> &[char] {
    let b = b.min(c.len());
    if a >= b { &c[0..0] } else { &c[a..b] }
}


impl Kernel {
    #[inline]
    fn at(&self, b: &Bits, c: &[char], i: usize) -> bool {
        i < c.len() && b.has(c[i])
    }
    #[inline]
    fn lit_at(&self, c: &[char], i: usize, ch: u8) -> bool {
        i < c.len() && self.lit[ch as usize].has(c[i])
    }
    #[inline]
    fn lits(&self, c: &[char], p: usize, s: &[u8]) -> bool {
        if p + s.len() > c.len() {
            return false;
        }
        for (k, &ch) in s.iter().enumerate() {
            if !self.lit[ch as usize].has(c[p + k]) {
                return false;
            }
        }
        true
    }
    #[inline]
    fn run(&self, b: &Bits, c: &[char], p: usize, cap: usize) -> usize {
        let mut k = 0;
        while k < cap && p + k < c.len() && b.has(c[p + k]) {
            k += 1;
        }
        k
    }
    #[inline]
    fn bnd(&self, c: &[char], i: usize) -> bool {
        let a = i > 0 && i <= c.len() && self.w.has(c[i - 1]);
        let b = i < c.len() && self.w.has(c[i]);
        a != b
    }
    /// (?:\.\d+) repetitions from q: ends after each group
    fn groups(&self, c: &[char], mut q: usize) -> Vec<usize> {
        let mut ends = Vec::new();
        while self.lit_at(c, q, b'.') {
            let g = self.run(&self.d, c, q + 1, BIG);
            if g == 0 {
                break;
            }
            q += 1 + g;
            ends.push(q);
        }
        ends
    }
    fn noise_at(&self, c: &[char], p: usize) -> Option<usize> {
        let ch = c[p];
        let lc = self.lit[b'c' as usize].has(ch);
        let lv = self.lit[b'v' as usize].has(ch);
        // alternatives 2, 3, 4, 6, 7 start with \b and a \w char (AZ, v, \d, 1, 2 are all inside \w): \b there == word start
        let ws = self.w.has(ch) && !(p > 0 && self.w.has(c[p - 1]));
        if !(ws || lc || lv) {
            return None;
        }
        // 1: CVE-\d{4}-\d{4,7}
        if lc && self.lits(c, p, b"cve-") {
            let q = p + 4;
            if self.run(&self.d, c, q, 4) == 4 && self.lit_at(c, q + 4, b'-') {
                let r = self.run(&self.d, c, q + 5, 7);
                if r >= 4 {
                    return Some(q + 5 + r);
                }
            }
        }
        let b0 = ws;
        // 2: \b[A-Z]{2,8}-\d{2,4}-\d+\b
        if b0 {
            let l = self.run(&self.az, c, p, 9);
            if (2..=8).contains(&l) && self.lit_at(c, p + l, b'-') {
                let q = p + l + 1;
                let r1 = self.run(&self.d, c, q, 5);
                if (2..=4).contains(&r1) && self.lit_at(c, q + r1, b'-') {
                    let q2 = q + r1 + 1;
                    let r2 = self.run(&self.d, c, q2, BIG);
                    if r2 >= 1 && self.bnd(c, q2 + r2) {
                        return Some(q2 + r2);
                    }
                }
            }
        }
        // 3: \bv?\d+(?:\.\d+){2,}\b   (v and \d disjoint: dropping the v cannot help)
        if b0 {
            let q = p + if self.lit_at(c, p, b'v') { 1 } else { 0 };
            let r = self.run(&self.d, c, q, BIG);
            if r >= 1 {
                let ends = self.groups(c, q + r);
                let mut k = ends.len();
                while k >= 2 {
                    if self.bnd(c, ends[k - 1]) {
                        return Some(ends[k - 1]);
                    }
                    k -= 1;
                }
            }
        }
        // 4: \bv\d+(?:\.\d+)+\b
        if b0 && self.lit_at(c, p, b'v') {
            let r = self.run(&self.d, c, p + 1, BIG);
            if r >= 1 {
                let ends = self.groups(c, p + 1 + r);
                let mut k = ends.len();
                while k >= 1 {
                    if self.bnd(c, ends[k - 1]) {
                        return Some(ends[k - 1]);
                    }
                    k -= 1;
                }
            }
        }
        // 5: version["=:\s]+v?[\d.]+
        if lv && self.lits(c, p, b"version") {
            let mut q = p + 7;
            let r = self.run(&self.vs, c, q, BIG);
            if r >= 1 {
                q += r;
                if self.lit_at(c, q, b'v') {
                    let g = self.run(&self.ddot, c, q + 1, BIG);
                    if g >= 1 {
                        return Some(q + 1 + g);
                    }
                }
                let g = self.run(&self.ddot, c, q, BIG);
                if g >= 1 {
                    return Some(q + g);
                }
            }
        }
        // 6: \b\d{1,2}:\d{2}(?::\d{2})?\b
        if b0 {
            let r = self.run(&self.d, c, p, 3);
            if (r == 1 || r == 2) && self.lit_at(c, p + r, b':') {
                let q = p + r + 1;
                if self.run(&self.d, c, q, 2) == 2 {
                    let q = q + 2;
                    if self.lit_at(c, q, b':') && self.run(&self.d, c, q + 1, 2) == 2 && self.bnd(c, q + 3) {
                        return Some(q + 3);
                    }
                    if self.bnd(c, q) {
                        return Some(q);
                    }
                }
            }
        }
        // 7: \b(?:19|20)\d{2}\b
        if b0 && ((self.lit_at(c, p, b'1') && self.lit_at(c, p + 1, b'9')) || (self.lit_at(c, p, b'2') && self.lit_at(c, p + 1, b'0')))
            && self.run(&self.d, c, p + 2, 2) == 2 && self.bnd(c, p + 4)
        {
            return Some(p + 4);
        }
        None
    }
    fn ver_at(&self, c: &[char], p: usize) -> Option<usize> {
        if !(self.lit[b'c' as usize].has(c[p]) || self.lit[b'v' as usize].has(c[p])) {
            return None;
        }
        // cvss\s*[:v]?\s*(?:[234]\.[01]|[234])(?![\d.])
        if self.lits(c, p, b"cvss") {
            let mut q = p + 4;
            q += self.run(&self.s, c, q, BIG);
            if self.at(&self.colv, c, q) {
                q += 1;
            }
            q += self.run(&self.s, c, q, BIG);
            if self.at(&self.d234, c, q) {
                if self.lit_at(c, q + 1, b'.') && self.at(&self.d01, c, q + 2) && !self.at(&self.ddot, c, q + 3) {
                    return Some(q + 3);
                }
                if !self.at(&self.ddot, c, q + 1) {
                    return Some(q + 1);
                }
            }
        }
        // \bv[234]\.[01]\b(?!\.\d)
        if self.bnd(c, p) && self.lit_at(c, p, b'v') && self.at(&self.d234, c, p + 1) && self.lit_at(c, p + 2, b'.')
            && self.at(&self.d01, c, p + 3) && self.bnd(c, p + 4) && !(self.lit_at(c, p + 4, b'.') && self.at(&self.d, c, p + 5))
        {
            return Some(p + 4);
        }
        None
    }
    fn sub(&self, c: &[char], f: &dyn Fn(&[char], usize) -> Option<usize>, rep: &str) -> Vec<char> {
        let mut out = Vec::with_capacity(c.len());
        let (mut i, mut last) = (0usize, 0usize);
        while i < c.len() {
            if let Some(e) = f(c, i) {
                out.extend_from_slice(&c[last..i]);
                out.extend(rep.chars());
                i = e;
                last = e;
            } else {
                i += 1;
            }
        }
        out.extend_from_slice(&c[last..]);
        out
    }
    fn ctx_at(&self, c: &[char], p: usize) -> Option<usize> {
        if !(self.lit[b'c' as usize].has(c[p]) || self.lit[b's' as usize].has(c[p])) {
            return None;
        }
        for w in CTXW.iter() {
            if self.lits(c, p, w) {
                return Some(p + w.len());
            }
        }
        None
    }
    fn strip(&self, c: &[char]) -> Vec<char> {
        let a = self.sub(c, &|c, p| self.noise_at(c, p), " ");
        let b = self.sub(&a, &|c, p| self.ver_at(c, p), "CVSS ");
        if !b.contains(&'[') {
            return b;
        }
        let s: String = b.into_iter().collect();
        s.replace("[masked]", "").replace("[CVSS vector masked]", "").chars().collect()
    }
    /// leak_audit.NUM.search(s): (?<![\w.\-])(10(?:\.0)?|\d(?:[.,]\d)?)(?![\w.,\-:]\d|\-\d|:\d)  (no flags)
    fn num_search(&self, s: &[char]) -> bool {
        let n = s.len();
        let d = |i: usize| i < n && self.d.has(s[i]);
        let la_ok = |e: usize| !(e < n && (self.w.has(s[e]) || matches!(s[e], '.' | ',' | '-' | ':')) && d(e + 1));
        for p in 0..n {
            if p > 0 && (self.w.has(s[p - 1]) || s[p - 1] == '.' || s[p - 1] == '-') {
                continue;
            }
            let mut ends: Vec<usize> = Vec::with_capacity(4);
            if s[p] == '1' && p + 1 < n && s[p + 1] == '0' {
                if p + 3 < n && s[p + 2] == '.' && s[p + 3] == '0' {
                    ends.push(p + 4);
                }
                ends.push(p + 2);
            }
            if d(p) {
                if p + 2 < n && (s[p + 1] == '.' || s[p + 1] == ',') && d(p + 2) {
                    ends.push(p + 3);
                }
                ends.push(p + 1);
            }
            if ends.into_iter().any(|e| la_ok(e)) {
                return true;
            }
        }
        false
    }
    /// leak_audit.SEVW.search(s): \b(critical|high|medium|moderate|low)\b, re.I
    fn sevw_search(&self, s: &[char]) -> bool {
        (0..s.len()).any(|p| self.bnd(s, p) && SEVWS.iter().any(|w| self.lits(s, p, w) && self.bnd(s, p + w.len())))
    }
    fn low(&self, c: &[char]) -> String {
        let mut o = String::with_capacity(c.len());
        for &x in c {
            if x.is_ascii() {
                o.push(x.to_ascii_lowercase());
                continue;
            }
            match self.lower.get(&x) {
                Some(l) => o.push_str(l),
                None => o.push(x),
            }
        }
        o
    }
    fn lab_at(&self, c: &[char], p: usize) -> Option<(usize, usize)> {
        if !self.lab_first.has(c[p]) {
            return None;
        }
        for g in G1.iter() {
            if !self.lits(c, p, g) {
                continue;
            }
            let mut q = p + g.len();
            q += self.run(&self.s, c, q, BIG);
            if self.lits(c, q, b"impact") {
                q += 6;
            }
            q += self.run(&self.s, c, q, BIG);
            if self.at(&self.sepc, c, q) {
                q += 1;
            }
            q += self.run(&self.s, c, q, BIG);
            for w in G2.iter() {
                if self.lits(c, q, w) && self.bnd(c, q + w.len()) {
                    return Some((p + g.len(), q + w.len()));
                }
            }
        }
        None
    }
}

#[pymethods]
impl Kernel {
    #[new]
    fn new(tables: HashMap<String, Vec<(u32, u32)>>, lits: Vec<Vec<(u32, u32)>>, strong: Vec<String>, anchor: String,
           lower: Vec<(u32, String)>) -> PyResult<Self> {
        let lta: Vec<(u32, u32)> = lower.iter().filter(|(k, v)| *k >= 128 && v.chars().any(|x| x.is_ascii())).map(|(k, _)| (*k, *k)).collect();
        let t = |k: &str| -> PyResult<Bits> {
            Bits::new(tables.get(k).ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(k.to_string()))?)
        };
        if lits.len() != 128 {
            return Err(pyo3::exceptions::PyValueError::new_err("lits must have 128 entries"));
        }
        let lit = lits.iter().map(|r| Bits::new(r)).collect::<PyResult<Vec<_>>>()?;
        let strong = RegexSet::new(&strong).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let anchor = Regex::new(&anchor).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let lab_first = Bits::union(&[&lit[b'a' as usize], &lit[b'p' as usize], &lit[b'u' as usize], &lit[b's' as usize],
                                      &lit[b'c' as usize], &lit[b'i' as usize]]);
        let labels = AhoCorasick::builder().ascii_case_insensitive(true).build(LABEL_WORDS)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Ok(Kernel { d: t("d")?, w: t("w")?, s: t("s")?, lit, az: t("az")?, colv: t("colv")?, vs: t("vs")?, d234: t("d234")?,
                    d01: t("d01")?, sepc: t("sepc")?, ddot: t("ddot")?, strong, anchor, pysp: t("pysp")?,
                    lowers_to_ascii: Bits::new(&lta)?, lab_first, labels,
                    lower: lower.into_iter().filter_map(|(k, v)| char::from_u32(k).map(|c| (c, v))).collect() })
    }
    fn strip_noise(&self, py: Python<'_>, t: &str) -> String {
        py.allow_threads(|| {
            let c: Vec<char> = t.chars().collect();
            let a = self.sub(&c, &|c, p| self.noise_at(c, p), " ");
            let b = self.sub(&a, &|c, p| self.ver_at(c, p), "CVSS ");
            let s: String = b.into_iter().collect();
            s.replace("[masked]", "").replace("[CVSS vector masked]", "")
        })
    }
    fn noise_sub(&self, t: &str) -> String {
        let c: Vec<char> = t.chars().collect();
        self.sub(&c, &|c, p| self.noise_at(c, p), " ").into_iter().collect()
    }
    fn ver_sub(&self, t: &str) -> String {
        let c: Vec<char> = t.chars().collect();
        self.sub(&c, &|c, p| self.ver_at(c, p), "CVSS ").into_iter().collect()
    }
    fn ctx_search(&self, py: Python<'_>, t: &str) -> bool {
        py.allow_threads(|| {
            let c: Vec<char> = t.chars().collect();
            (0..c.len()).any(|p| self.ctx_at(&c, p).is_some())
        })
    }
    fn ctx_find(&self, py: Python<'_>, t: &str) -> Vec<(usize, usize)> {
        py.allow_threads(|| {
            let c: Vec<char> = t.chars().collect();
            let mut out = Vec::new();
            let mut p = 0;
            while p < c.len() {
                if let Some(e) = self.ctx_at(&c, p) {
                    out.push((p, e));
                    p = e;
                } else {
                    p += 1;
                }
            }
            out
        })
    }
    fn lab_find(&self, py: Python<'_>, t: &str) -> Vec<(usize, usize)> {
        py.allow_threads(|| {
            let c: Vec<char> = t.chars().collect();
            let mut out = Vec::new();
            let mut p = 0;
            while p < c.len() {
                if let Some((g1e, e)) = self.lab_at(&c, p) {
                    out.push((p, g1e));
                    p = if e > p { e } else { p + 1 };
                } else {
                    p += 1;
                }
            }
            out
        })
    }
    fn strong(&self, py: Python<'_>, t: &str) -> (u64, Vec<String>, Vec<String>) {
        py.allow_threads(|| self.strong_inner(t))
    }
    /// everything leak_audit.audit_text and the strong scan need from one text, in one call:
    /// (hits, examples [(kind, [str])] in first-append order without metric_table, metric_table count, windows, ns, smask, acs, anums)
    #[allow(clippy::type_complexity)]
    fn audit(&self, py: Python<'_>, t: &str) -> (Vec<String>, Vec<(String, Vec<String>)>, Option<usize>, Vec<(String, String)>,
                                                 Option<String>, u64, Vec<String>, Vec<String>) {
        py.allow_threads(|| self.audit_impl(t, &mut [0u64; 9]))
    }
    /// audit(t) with nanoseconds per phase: decode, ns+any_vector, bare+ctx check, strip+windows, masked-vector scan,
    /// lower+label words, LAB, strong, total
    fn audit_prof(&self, py: Python<'_>, t: &str) -> Vec<u64> {
        py.allow_threads(|| {
            let mut p = [0u64; 9];
            let t0 = std::time::Instant::now();
            let _ = self.audit_impl(t, &mut p);
            p[8] = t0.elapsed().as_nanos() as u64;
            p.to_vec()
        })
    }
}

macro_rules! lap {
    ($p:expr, $i:expr, $tk:ident) => {{
        let n = std::time::Instant::now();
        $p[$i] += (n - $tk).as_nanos() as u64;
        $tk = n;
    }};
}

impl Kernel {
    #[allow(clippy::type_complexity)]
    fn audit_impl(&self, t: &str, prof: &mut [u64; 9]) -> (Vec<String>, Vec<(String, Vec<String>)>, Option<usize>, Vec<(String, String)>,
                                                          Option<String>, u64, Vec<String>, Vec<String>) {
        let mut tk = std::time::Instant::now();
            let c: Vec<char> = t.chars().collect();
            lap!(prof, 0, tk);
            let mut hits: Vec<String> = Vec::new();
            let mut ex: Vec<(String, Vec<String>)> = Vec::new();
            let mut add = |hits: &mut Vec<String>, ex: &mut Vec<(String, Vec<String>)>, k: &str, v: String| {
                if !hits.iter().any(|h| h == k) {
                    hits.push(k.to_string());
                }
                match ex.iter_mut().find(|(kk, _)| kk == k) {
                    Some((_, l)) => l.push(v),
                    None => ex.push((k.to_string(), vec![v])),
                }
            };
            // ns = "".join(t.split()); any_vector
            // "AV:" in "".join(t.split()): an A, then (past str.isspace chars) a V, then a colon
            let nxt = |mut j: usize| { while j < c.len() && self.pysp.has(c[j]) { j += 1; } j };
            let has_av = c.iter().enumerate().any(|(i, &x)| x == 'A' && { let j = nxt(i + 1); j < c.len() && c[j] == 'V' && { let k = nxt(j + 1); k < c.len() && c[k] == ':' } });
            let ns: Vec<char> = if has_av { c.iter().copied().filter(|&x| !self.pysp.has(x)).collect() } else { Vec::new() };
            let av: [char; 3] = ['A', 'V', ':'];
            let f = if has_av { find_seq(&ns, &av, 0) } else { None };
            if let Some(f) = f {
                let n = ns.len();
                let hit = (0..n).any(|i| {
                    let g = |k: usize| if i + k < n { ns[i + k] } else { '\0' };
                    g(0) == 'A' && g(1) == 'V' && g(2) == ':' && matches!(g(3), 'N' | 'A' | 'L' | 'P') && g(4) == '/' && g(5) == 'A'
                        && g(6) == 'C' && g(7) == ':' && matches!(g(8), 'L' | 'H' | 'M') && g(9) == '/'
                        && ((g(10) == 'P' && g(11) == 'R') || (g(10) == 'A' && g(11) == 'u')) && g(12) == ':'
                });
                if hit {
                    // ns[f - 40: f + 60] with Python slice semantics (a negative start counts from the end)
                    let a = f as i64 - 40;
                    let a = if a < 0 { (a + n as i64).max(0) as usize } else { a as usize };
                    add(&mut hits, &mut ex, "any_vector", s_of(sl(&ns, a, f + 60)));
                }
            }
            lap!(prof, 1, tk);
            // CTX on the text without mask tokens -> windows on the noise-stripped text
            let toks = t.contains("[masked]") || t.contains("[CVSS vector masked]");
            let bare_v: Vec<char> = if toks { t.replace("[masked]", "").replace("[CVSS vector masked]", "").chars().collect() } else { Vec::new() };
            let bare: &[char] = if toks { &bare_v } else { &c };
            let mut windows: Vec<(String, String)> = Vec::new();
            
            let has_ctx = (0..bare.len()).any(|p| self.ctx_at(bare, p).is_some());
            lap!(prof, 2, tk);
            if has_ctx {
                let tv = self.strip(&c);
                let mut p = 0;
                while p < tv.len() {
                    if let Some(me) = self.ctx_at(&tv, p) {
                        let ms = p;
                        let w = sl(&tv, me, me + 60);
                        if self.num_search(sl(w, 0, 30)) {
                            add(&mut hits, &mut ex, "any_score", s_nl(sl(&tv, ms.saturating_sub(40), me + 40)));
                        }
                        windows.push((s_of(w), s_nl(sl(&tv, ms.saturating_sub(40), me + 60))));
                        if self.sevw_search(sl(w, 0, 20)) {
                            add(&mut hits, &mut ex, "severity", s_nl(sl(&tv, ms.saturating_sub(40), me + 40)));
                        }
                        p = me;
                    } else {
                        p += 1;
                    }
                }
            }
            lap!(prof, 3, tk);
            // score beside a masked vector
            let mut from = 0;
            while let Some(st) = find_seq(&c, &VMASK, from) {
                let e = st + VMASK.len();
                let mut a0 = st.saturating_sub(25);
                while a0 > 0 && !self.pysp.has(c[a0 - 1]) && st - a0 < 60 {
                    a0 -= 1;
                }
                let mut around: Vec<char> = c[a0..st].to_vec();
                around.extend([' ', '|', ' ']);
                around.extend_from_slice(sl(&c, e, e + 25));
                if self.num_search(&self.strip(&around)) {
                    add(&mut hits, &mut ex, "score_beside_vector", s_nl(&around));
                }
                from = e;
            }
            lap!(prof, 4, tk);
            // metric table
            let mut mt = None;
            // sum(w in t.lower() for w in LABEL_WORDS): raw ASCII-case-insensitive scan unless a char lowers to ASCII
            let mut seen = [false; 11];
            let mut nw = 0;
            let low_s: String;
            let hay: &str = if c.iter().any(|&x| self.lowers_to_ascii.has(x)) { low_s = self.low(&c); &low_s } else { t };
            for m in self.labels.find_overlapping_iter(hay) {
                let i = m.pattern().as_usize();
                if !seen[i] {
                    seen[i] = true;
                    nw += 1;
                    if nw >= 3 {
                        break;
                    }
                }
            }
            lap!(prof, 5, tk);
            if nw >= 3 || c.iter().any(|&x| x == '\u{130}' || x == '\u{131}' || x == '\u{17f}') {
                let mut labs: Vec<String> = Vec::new();
                let mut p = 0;
                while p < c.len() {
                    if let Some((g1e, e)) = self.lab_at(&c, p) {
                        let l = self.low(&c[p..g1e]);
                        if !labs.contains(&l) {
                            labs.push(l);
                        }
                        p = e;
                    } else {
                        p += 1;
                    }
                }
                if labs.len() >= 3 {
                    if !hits.iter().any(|h| h == "metric_table") {
                        hits.push("metric_table".to_string());
                    }
                    mt = Some(labs.len());
                }
            }
            lap!(prof, 6, tk);
            let (sm, acs, an) = self.strong_inner(t);
            lap!(prof, 7, tk);
            (hits, ex, mt, windows, if has_av { Some(s_of(&ns)) } else { None }, sm, acs, an)
    }
}

impl Kernel {
    fn strong_inner(&self, t: &str) -> (u64, Vec<String>, Vec<String>) {
            let mut mask = 0u64;
            for i in self.strong.matches(t).iter() {
                mask |= 1u64 << i;
            }
            // whitespace-free lower-cased text (DuckDB lower(regexp_replace(text, '\s+', '', 'g'))): RE2 \s = [\t\n\f\r ]
            let mut norm: Vec<char> = Vec::with_capacity(t.len());
            for ch in t.chars() {
                if matches!(ch, '\t' | '\n' | '\x0c' | '\r' | ' ') {
                    continue;
                }
                if ch.is_ascii() {
                    norm.push(ch.to_ascii_lowercase());
                } else if ch == '\u{130}' {
                    norm.push('i');
                } else {
                    let mut l = ch.to_lowercase();
                    match (l.next(), l.next()) {
                        (Some(x), None) => norm.push(x),
                        _ => norm.push(ch),
                    }
                }
            }
            let mut acs: Vec<String> = Vec::new();
            let mut i = 0;
            while i + 3 <= norm.len() {
                if norm[i] == 'a' && norm[i + 1] == 'c' && norm[i + 2] == ':' {
                    let s: String = norm[i..(i + 40).min(norm.len())].iter().collect();
                    if !acs.contains(&s) {
                        acs.push(s);
                    }
                }
                i += 1;
            }
            // first ASCII digit within 40 [^0-9\n] chars after each anchor occurrence (every start position)
            let mut anums: Vec<String> = Vec::new();
            let mut start = 0;
            while start <= t.len() {
                let m = match self.anchor.find_at(t, start) {
                    Some(m) => m,
                    None => break,
                };
                let mut gap = 0usize;
                let rest = &t[m.end()..];
                let mut it = rest.char_indices();
                while let Some((bi, ch)) = it.next() {
                    if ch.is_ascii_digit() {
                        let s: String = rest[bi..].chars().take(4).collect();
                        if !anums.contains(&s) {
                            anums.push(s);
                        }
                        break;
                    }
                    if ch == '\n' || gap == 40 {
                        break;
                    }
                    gap += 1;
                }
                let first = t[m.start()..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                start = m.start() + first;
            }
            (mask, acs, anums)
            }
}

#[pymodule]
fn leakscan(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Kernel>()?;
    Ok(())
}
