//! The teacher-view masker r4 (production mask_vectors.py 98321dec rules + r2 residual pass + r4 routing), ported line by line
//! from Python. Every regular expression runs on engine.rs with Python's semantics; every Python string operation the rules use
//! (lower(), strip(), split("\n"), find, slicing, "in") is reproduced on code points. Names follow mask_vectors.py.
use crate::cvss;
use crate::engine::{Engine, M};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub const VEC: usize = 0;
pub const CELL: usize = 1;
pub const ONE_VAL: usize = 2;
pub const ANCHOR: usize = 3;
pub const NUM: usize = 4;
pub const INT_AFTER: usize = 5;
pub const INT_SUB: usize = 6;
pub const SEV: usize = 7;
pub const SEV_ANCHOR: usize = 8;
pub const SCORE_FORMS: usize = 9;
pub const SEV_LABEL: usize = 10;
pub const SEV_BEFORE: usize = 11;
pub const TABLE_HDR: usize = 12;
pub const COL_NUM: usize = 13;
pub const COL_VERSION: usize = 14;
pub const VERSION_BEFORE: usize = 15;
pub const SEV_NUM: usize = 16;
pub const ADJ_A: usize = 17;
pub const ADJ_B: usize = 18;
pub const ADJ_C: usize = 19;
pub const ADJ_VERSION: usize = 20;
pub const VAL_LINE: usize = 21;
pub const CVSS_LINE: usize = 22;
pub const SF2: [usize; 5] = [23, 24, 25, 26, 27];
pub const ARROW: usize = 28;
pub const LOOSE_VEC: usize = 29;
pub const AV_TRIGGER: usize = 30;
pub const DECIMAL: usize = 31;
pub const CVSS_ANY: usize = 32;
pub const SCORE_TRIG: usize = 33;
pub const SEVDEC_TRIG: usize = 34;
pub const LABEL_TRIG: usize = 35;
pub const CVSS_TRIG: usize = 36;
pub const INL_LETTERS3: usize = 37;
pub const INL_CVSS_I: usize = 38;
pub const INL_ARROW_CTX: usize = 39;
pub const INL_EPSS: usize = 40;
pub const PAIR: usize = 41;
pub const NAMES: [&str; 42] = ["VEC", "CELL", "ONE_VAL", "ANCHOR", "NUM", "INT_AFTER", "INT_SUB", "SEV", "SEV_ANCHOR", "SCORE_FORMS",
    "SEV_LABEL", "SEV_BEFORE", "TABLE_HDR", "COL_NUM", "COL_VERSION", "VERSION_BEFORE", "SEV_NUM", "ADJ_A", "ADJ_B", "ADJ_C",
    "ADJ_VERSION", "VAL_LINE", "CVSS_LINE", "SCORE_FORMS2_0", "SCORE_FORMS2_1", "SCORE_FORMS2_2", "SCORE_FORMS2_3", "SCORE_FORMS2_4",
    "ARROW", "LOOSE_VEC", "AV_TRIGGER", "DECIMAL", "CVSS_ANY", "SCORE_TRIG", "SEVDEC_TRIG", "LABEL_TRIG", "CVSS_TRIG",
    "INL_LETTERS3", "INL_CVSS_I", "INL_ARROW_CTX", "INL_EPSS", "PAIR"];

const R_VEC: u8 = 0; // "[CVSS vector masked]"  (sorts before "[masked]", as the strings do)
const R_MASK: u8 = 1; // "[masked]"
const K_VECTOR: usize = 0;
const K_TABLE: usize = 1;
const K_SCORE: usize = 2;
const K_SEV: usize = 3;

pub struct Cfg {
    pub score_words: Vec<Vec<char>>,
    pub sev_words: Vec<Vec<char>>,
    pub label_words: Vec<Vec<char>>,
    pub versions: Vec<String>,
    pub casefold_odd: Vec<char>,
    pub long: usize,
    pub full_scan_max: usize,
    pub zone_margin: usize,
    pub score_win: usize,
    pub near_cvss: usize,
    pub after_vec: usize,
    pub sev_win: usize,
    pub table_win: usize,
    pub window: usize,
    pub min_labels: usize,
}

pub struct Masker {
    pub e: Engine,
    pub cfg: Cfg,
    pub pysp: usize,                    // table id: str.isspace
    pub dtab: usize,                    // table id: \d (== \p{Nd}, fastre's check)
    pub lower: HashMap<char, String>,   // str.lower per char, where it differs
    pub dec: HashMap<char, u32>,        // unicodedata.decimal for \d characters
    g: HashMap<(usize, &'static str), usize>,
    /// RE2-syntax equivalents of the long-text triggers (fastre.exact output, as the production masker runs them on texts of
    /// LONG chars or more): AV_TRIG, CVSS_TRIG, SCORE_TRIG, SEVDEC_TRIG, LABEL_TRIG, CVSS_ANY_2
    pub re2: Vec<regex::Regex>,
    /// nanoseconds per phase, summed over calls: zones, vectors, tables, anchored, forms, sev_beside, labeled, value_runs,
    /// more_forms, adjacent, sort+assembly, residual pass, decode
    pub prof: [AtomicU64; 19],
    pub scan: cvss::Scan,
    /// first character -> words, for the short-path str.find zones: "cvss", SCORE_WORDS, LABEL_WORDS
    w_cvss: Wd,
    w_score: Wd,
    w_label: Wd,
}
/// words looked up by first character (ASCII table + map for the rest)
pub struct Wd {
    ascii: Vec<Vec<Vec<char>>>,
    other: HashMap<char, Vec<Vec<char>>>,
}
impl Wd {
    fn new(words: &[Vec<char>]) -> Wd {
        let mut ascii = vec![Vec::new(); 128];
        let mut other: HashMap<char, Vec<Vec<char>>> = HashMap::new();
        for w in words {
            if let Some(&c) = w.first() {
                if c.is_ascii() { ascii[c as usize].push(w.clone()) } else { other.entry(c).or_default().push(w.clone()) }
            }
        }
        Wd { ascii, other }
    }
    /// every occurrence of every word in low (str.find in a loop: overlapping), in no particular order
    fn finds(&self, low: &[char], out: &mut Vec<(usize, usize)>) {
        for (j, &c) in low.iter().enumerate() {
            let ws = if c.is_ascii() { &self.ascii[c as usize] } else { match self.other.get(&c) { Some(v) => v, None => continue } };
            for w in ws {
                if j + w.len() <= low.len() && low[j..j + w.len()] == w[..] {
                    out.push((j, j + w.len()));
                }
            }
        }
    }
}
pub const RE2_AV: usize = 0;
pub const RE2_CVSS: usize = 1;
pub const RE2_SCORE: usize = 2;
pub const RE2_SEVDEC: usize = 3;
pub const RE2_LABEL: usize = 4;
pub const RE2_CVSS_ANY: usize = 5;

/// (start, end) of every leftmost-first match, as code-point offsets of s
pub fn re_spans(rx: &regex::Regex, s: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let (mut bpos, mut cpos) = (0usize, 0usize);
    for m in rx.find_iter(s) {
        cpos += s[bpos..m.start()].chars().count();
        let ce = cpos + m.as_str().chars().count();
        out.push((cpos, ce));
        cpos = ce;
        bpos = m.end();
    }
    out
}

struct Fallback;
type Spans = Vec<(usize, usize, u8)>;
type Zones = Option<Vec<(usize, usize)>>; // None = the whole text

impl Masker {
    pub fn new(e: Engine, cfg: Cfg, pysp: usize, dtab: usize, lower: HashMap<char, String>, dec: HashMap<char, u32>, re2_src: Vec<String>) -> Result<Masker, String> {
        if re2_src.len() != 6 {
            return Err("six RE2 patterns expected".into());
        }
        let re2 = re2_src.iter().map(|p| regex::RegexBuilder::new(p).size_limit(1 << 28).dfa_size_limit(1 << 28).build().map_err(|x| x.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        for (i, n) in NAMES.iter().enumerate() {
            if e.progs.len() <= i || e.progs[i].name != *n {
                return Err(format!("pattern {} expected at {}", n, i));
            }
        }
        let mut g = HashMap::new();
        let want: &[(usize, &[&'static str])] = &[(CELL, &["label", "vals"]), (SCORE_FORMS, &["n", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9", "s", "s2"]),
            (SEV_LABEL, &["s"]), (SEV_BEFORE, &["s"]), (SEV_ANCHOR, &["s"]), (SEV_NUM, &["n"]), (INT_AFTER, &["n"]), (INT_SUB, &["n"]),
            (ADJ_A, &["s", "n"]), (ADJ_B, &["s", "n"]), (ADJ_C, &["n"]), (SF2[0], &["n"]), (SF2[1], &["n"]), (SF2[2], &["n"]), (SF2[3], &["n"]),
            (SF2[4], &["n"]), (ARROW, &["n"]), (PAIR, &["n"])];
        for (p, names) in want {
            for n in names.iter() {
                g.insert((*p, *n), e.gid(*p, n));
            }
        }
        let (w_cvss, w_score, w_label) = (Wd::new(&[vec!['c', 'v', 's', 's']]), Wd::new(&cfg.score_words), Wd::new(&cfg.label_words));
        Ok(Masker { e, cfg, pysp, dtab, lower, dec, g, re2, prof: Default::default(), scan: cvss::Scan::new(),
                    w_cvss, w_score, w_label })
    }
    #[inline]
    fn gi(&self, p: usize, n: &'static str) -> usize {
        self.g[&(p, n)]
    }
    #[inline]
    fn sp(&self, c: char) -> bool {
        self.e.tabs[self.pysp].has(c)
    }
    fn low_s(&self, c: &[char]) -> String {
        let mut o = String::with_capacity(c.len());
        for x in c {
            if x.is_ascii() {
                o.push(x.to_ascii_lowercase());
                continue;
            }
            match self.lower.get(x) {
                Some(l) => o.push_str(l),
                None => o.push(*x),
            }
        }
        o
    }
    fn lower_has(&self, c: &[char], w: &str) -> bool {
        self.low_s(c).contains(w)
    }
    fn s_of(c: &[char]) -> String {
        c.iter().collect()
    }
    fn sl(t: &[char], a: usize, b: usize) -> &[char] {
        let b = b.min(t.len());
        if a >= b { &t[0..0] } else { &t[a..b] }
    }

    // ---- zones ---------------------------------------------------------------------------------------------------
    fn merge(&self, mut points: Vec<(usize, usize)>, back: usize, fwd: usize, n: usize) -> Vec<(usize, usize)> {
        points.sort();
        let mut zs: Vec<(usize, usize)> = Vec::new();
        for (s, e) in points {
            let lo = s.saturating_sub(back);
            let hi = (e + fwd).min(n);
            if let Some(last) = zs.last_mut() {
                if lo <= last.1 + self.cfg.zone_margin {
                    if hi > last.1 {
                        last.1 = hi;
                    }
                    continue;
                }
            }
            zs.push((lo, hi));
        }
        zs
    }
    fn trig(&self, p: usize, t: &[char]) -> Vec<(usize, usize)> {
        self.e.finditer(p, t, 0, t.len()).iter().map(|m| (m.s(), m.e())).collect()
    }
    /// (vec, score, cell) zones; low is the per-char lower-cased text (short path only)
    fn zones(&self, t: &[char], ts: &str, low: Option<&[char]>) -> (Vec<(usize, usize)>, Vec<(usize, usize)>, Vec<(usize, usize)>) {
        let n = t.len();
        let mut tk = Instant::now();
        if n >= self.cfg.long {
            let mut v = re_spans(&self.re2[RE2_AV], ts);
            v.extend(re_spans(&self.re2[RE2_CVSS], ts));
            self.lap(13, &mut tk);
            let mut s = re_spans(&self.re2[RE2_SCORE], ts);
            self.lap(14, &mut tk);
            s.extend(re_spans(&self.re2[RE2_SEVDEC], ts));
            self.lap(15, &mut tk);
            let c = re_spans(&self.re2[RE2_LABEL], ts);
            self.lap(16, &mut tk);
            let r = (self.merge(v, 64, 64, n), self.merge(s, 96, 224, n), self.merge(c, 64, 64, n));
            self.lap(17, &mut tk);
            return r;
        }
        let low = low.unwrap();
        let mut v = self.trig(AV_TRIGGER, t);
        self.w_cvss.finds(low, &mut v);
        let mut s = Vec::new();
        self.w_score.finds(low, &mut s);
        for m in self.e.finditer(DECIMAL, t, 0, n) {
            let near = Self::sl(low, m.s().saturating_sub(24), m.e() + 24);
            if self.cfg.sev_words.iter().any(|w| near.len() >= w.len() && (0..=near.len() - w.len()).any(|j| near[j..j + w.len()] == w[..])) {
                s.push((m.s(), m.e()));
            }
        }
        let mut c = Vec::new();
        self.w_label.finds(low, &mut c);
        let r = (self.merge(v, 64, 64, n), self.merge(s, 96, 224, n), self.merge(c, 64, 64, n));
        self.lap(18, &mut tk);
        r
    }

    /// rx.finditer restricted to zones (mask_vectors._scan), or Fallback
    fn scan(&self, p: usize, t: &[char], z: &Zones) -> Result<Vec<M>, Fallback> {
        let n = t.len();
        let zs = match z {
            None => return Ok(self.e.finditer(p, t, 0, n)),
            Some(zs) => zs,
        };
        let mut out = Vec::new();
        let mut last = 0usize;
        for &(lo, hi) in zs {
            let pos = lo.max(last);
            if pos >= hi {
                continue;
            }
            let end = (hi + self.cfg.zone_margin).min(n);
            let mut fb = false;
            self.e.each(p, t, pos, end, &mut |m| {
                if m.s() >= hi {
                    return false;
                }
                if end < n && m.e() + 64 > end {
                    fb = true;
                    return false;
                }
                last = m.e();
                out.push(m.clone());
                true
            });
            if fb {
                return Err(Fallback);
            }
        }
        Ok(out)
    }
    /// matches lying inside [lo, hi), reading at most 64 past hi (mask_vectors._win); first_only stops after one
    fn win(&self, p: usize, t: &[char], lo: usize, hi: usize, first_only: bool) -> Vec<M> {
        let mut out = Vec::new();
        self.e.each(p, t, lo, (hi + 64).min(t.len()), &mut |m| {
            if m.e() > hi {
                return false;
            }
            out.push(m.clone());
            !first_only
        });
        out
    }
    fn search_slice(&self, p: usize, c: &[char]) -> bool {
        self.e.search(p, c, 0, c.len(), false).is_some()
    }
    fn is_version(&self, t: &[char], n: &M) -> bool {
        let g = Self::s_of(&t[n.s()..n.e()]);
        self.cfg.versions.iter().any(|v| *v == g) && self.search_slice(VERSION_BEFORE, Self::sl(t, n.s().saturating_sub(8), n.s()))
    }

    // ---- rules ---------------------------------------------------------------------------------------------------
    fn vectors(&self, t: &[char], z: &Zones, sp: &mut Spans, c: &mut [i64; 4]) -> Result<(), Fallback> {
        for m in self.scan(VEC, t, z)? {
            if t[m.s()..m.e()].iter().filter(|&&x| x == ':').count() < 4 {
                continue;
            }
            sp.push((m.s(), m.e(), R_VEC));
            c[K_VECTOR] += 1;
            if let Some(n) = self.win(NUM, t, m.e(), m.e() + self.cfg.after_vec, true).into_iter().next() {
                if !self.lower_has(Self::sl(t, m.e(), n.s()), "version") {
                    sp.push((n.s(), n.e(), R_MASK));
                    c[K_SCORE] += 1;
                }
            }
            for n in self.win(NUM, t, m.s().saturating_sub(self.cfg.after_vec), m.s(), false) {
                if !self.is_version(t, &n) && !self.lower_has(Self::sl(t, n.e(), m.s()), "version") {
                    sp.push((n.s(), n.e(), R_MASK));
                    c[K_SCORE] += 1;
                }
            }
        }
        Ok(())
    }
    fn norm_label(&self, c: &[char]) -> String {
        let l: Vec<char> = self.low_s(c).chars().collect();
        let mut o = String::new();
        let mut i = 0;
        while i < l.len() {
            if self.sp(l[i]) {
                while i < l.len() && self.sp(l[i]) {
                    i += 1;
                }
                o.push(' ');
            } else {
                o.push(l[i]);
                i += 1;
            }
        }
        o.replace(" impact", "")
    }
    fn tables(&self, t: &[char], z: &Zones, sp: &mut Spans, c: &mut [i64; 4]) -> Result<(), Fallback> {
        let cells = self.scan(CELL, t, z)?;
        let (gl, gv) = (self.gi(CELL, "label"), self.gi(CELL, "vals"));
        let pos: Vec<i64> = cells.iter().map(|m| m.s() as i64).collect();
        let labs: Vec<String> = cells.iter().map(|m| { let (a, b) = m.g(gl).unwrap(); self.norm_label(&t[a..b]) }).collect();
        let w = self.cfg.window as i64;
        for m in &cells {
            let s = m.s() as i64;
            let lo = pos.partition_point(|&x| x < s - w);
            let hi = pos.partition_point(|&x| x <= s + w);
            let mut d: Vec<&str> = Vec::new();
            for l in &labs[lo..hi.max(lo)] {
                if !d.contains(&l.as_str()) {
                    d.push(l.as_str());
                }
            }
            if d.len() >= self.cfg.min_labels {
                let (vs, ve) = m.g(gv).unwrap();
                let vals = &t[vs..ve];
                for v in self.e.finditer(ONE_VAL, vals, 0, vals.len()) {
                    sp.push((vs + v.s(), vs + v.e(), R_MASK));
                    c[K_TABLE] += 1;
                }
            }
        }
        Ok(())
    }
    fn anchored_scores(&self, t: &[char], ts: &str, z: &Zones, sp: &mut Spans, c: &mut [i64; 4]) -> Result<(), Fallback> {
        let cvss_pos: Vec<i64> = if t.len() >= self.cfg.long {
            re_spans(&self.re2[RE2_CVSS_ANY], ts).iter().map(|x| x.0 as i64).collect()
        } else {
            self.e.finditer(CVSS_ANY, t, 0, t.len()).iter().map(|m| m.s() as i64).collect()
        };
        for a in self.scan(ANCHOR, t, z)? {
            let w = self.low_s(&t[a.s()..a.e()]);
            if w == "score" || w == "scores" || w == "severity" {
                let i = cvss_pos.partition_point(|&x| x < a.s() as i64 - self.cfg.near_cvss as i64);
                if !(i < cvss_pos.len() && cvss_pos[i] <= (a.e() + self.cfg.near_cvss) as i64) {
                    if w == "severity" {
                        if let Some(m) = self.e.match_at(SEV_NUM, t, a.e(), t.len()) {
                            let (s, e) = m.g(self.gi(SEV_NUM, "n")).unwrap();
                            sp.push((s, e, R_MASK));
                            c[K_SCORE] += 1;
                        }
                    }
                    continue;
                }
            }
            let mut k = 0;
            for n in self.win(NUM, t, a.e(), a.e() + self.cfg.score_win, false) {
                if self.is_version(t, &n) {
                    continue;
                }
                sp.push((n.s(), n.e(), R_MASK));
                c[K_SCORE] += 1;
                k += 1;
                if k >= 3 {
                    break;
                }
            }
            if k == 0 {
                let p = if w.contains("sub") { INT_SUB } else { INT_AFTER };
                if let Some(m) = self.e.match_at(p, t, a.e(), t.len()) {
                    let (s, e) = m.g(self.gi(p, "n")).unwrap();
                    sp.push((s, e, R_MASK));
                    c[K_SCORE] += 1;
                }
            }
        }
        Ok(())
    }
    fn score_forms(&self, t: &[char], z: &Zones, sp: &mut Spans, c: &mut [i64; 4]) -> Result<(), Fallback> {
        const NS: [&str; 9] = ["n", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9"];
        for m in self.scan(SCORE_FORMS, t, z)? {
            for g in NS {
                if let Some((s, e)) = m.g(self.gi(SCORE_FORMS, g)) {
                    if e > s {
                        sp.push((s, e, R_MASK));
                        c[K_SCORE] += 1;
                    }
                }
            }
            for g in ["s", "s2"] {
                if let Some((s, e)) = m.g(self.gi(SCORE_FORMS, g)) {
                    if e > s {
                        sp.push((s, e, R_MASK));
                        c[K_SEV] += 1;
                    }
                }
            }
        }
        for m in self.scan(SEV_LABEL, t, z)? {
            if self.search_slice(INL_CVSS_I, Self::sl(t, m.s().saturating_sub(80), m.e() + 80)) {
                let (s, e) = m.g(self.gi(SEV_LABEL, "s")).unwrap();
                sp.push((s, e, R_MASK));
                c[K_SEV] += 1;
            }
        }
        Ok(())
    }
    fn severity_beside_scores(&self, t: &[char], sp: &mut Spans, c: &mut [i64; 4]) {
        let snap: Spans = sp.clone();
        let sw = self.cfg.sev_win;
        let mtok: Vec<char> = "[masked]".chars().collect();
        for (s0, e0, rep) in snap {
            if rep != R_MASK {
                continue;
            }
            if let Some(m) = self.win(SEV, t, e0, e0 + sw, true).into_iter().next() {
                // text[e0:m.start()].replace("[masked]", "")
                let seg = Self::sl(t, e0, m.s());
                let mut stripped: Vec<char> = Vec::with_capacity(seg.len());
                let mut i = 0;
                while i < seg.len() {
                    if i + mtok.len() <= seg.len() && seg[i..i + mtok.len()] == mtok[..] {
                        i += mtok.len();
                    } else {
                        stripped.push(seg[i]);
                        i += 1;
                    }
                }
                if !self.search_slice(INL_LETTERS3, &stripped) {
                    sp.push((m.s(), m.e(), R_MASK));
                    c[K_SEV] += 1;
                }
            }
            if let Some(m) = self.e.search(SEV_BEFORE, t, s0.saturating_sub(sw), s0, false) {
                let (s, e) = m.g(self.gi(SEV_BEFORE, "s")).unwrap();
                sp.push((s, e, R_MASK));
                c[K_SEV] += 1;
            }
        }
    }
    fn labeled_severity_and_columns(&self, t: &[char], z: &Zones, sp: &mut Spans, c: &mut [i64; 4]) -> Result<(), Fallback> {
        for m in self.scan(SEV_ANCHOR, t, z)? {
            let (s, e) = m.g(self.gi(SEV_ANCHOR, "s")).unwrap();
            sp.push((s, e, R_MASK));
            c[K_SEV] += 1;
        }
        for m in self.scan(TABLE_HDR, t, z)? {
            for n in self.win(COL_NUM, t, m.e(), m.e() + self.cfg.table_win, false) {
                if !self.search_slice(COL_VERSION, Self::sl(t, n.s().saturating_sub(14), n.s())) {
                    sp.push((n.s(), n.e(), R_MASK));
                    c[K_SCORE] += 1;
                }
            }
        }
        Ok(())
    }
    fn value_runs(&self, t: &[char]) -> Vec<(usize, usize)> {
        let mut lines: Vec<(usize, usize)> = Vec::new();
        let mut pos = 0;
        for (i, &x) in t.iter().enumerate() {
            if x == '\n' {
                lines.push((pos, i));
                pos = i + 1;
            }
        }
        lines.push((pos, t.len()));
        let isval: Vec<bool> = lines.iter().map(|&(a, b)| self.e.fullmatch(VAL_LINE, &t[a..b])).collect();
        let iscv: Vec<bool> = lines.iter().map(|&(a, b)| self.search_slice(CVSS_LINE, &t[a..b])).collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            if !isval[i] {
                i += 1;
                continue;
            }
            let mut j = i;
            while j + 1 < lines.len() && isval[j + 1] {
                j += 1;
            }
            let lo = i.saturating_sub(2);
            let hi = (j + 3).min(lines.len());
            if (lo..hi).any(|k| iscv[k]) {
                for &(a, b) in &lines[i..=j] {
                    let l = &t[a..b];
                    let st = l.iter().take_while(|&&x| self.sp(x)).count();
                    let rs = l.len() - l.iter().rev().take_while(|&&x| self.sp(x)).count();
                    // Python: s0 + st, s0 + len(l.rstrip()); an all-space line has lstrip == rstrip == ""
                    out.push((a + st, a + rs));
                }
            }
            i = j + 1;
        }
        out
    }
    fn more_forms(&self, t: &[char], zs: &Zones, zv: &Zones, sp: &mut Spans, c: &mut [i64; 4]) -> Result<(), Fallback> {
        let mut out: Vec<(usize, usize, u8, usize)> = Vec::new();
        for p in SF2 {
            for m in self.scan(p, t, zs)? {
                let (s, e) = m.g(self.gi(p, "n")).unwrap();
                out.push((s, e, R_MASK, K_SCORE));
            }
        }
        for m in self.scan(ARROW, t, zs)? {
            if self.search_slice(INL_ARROW_CTX, Self::sl(t, m.s().saturating_sub(120), m.s())) {
                let (s, e) = m.g(self.gi(ARROW, "n")).unwrap();
                out.push((s, e, R_MASK, K_SCORE));
            }
        }
        for m in self.scan(LOOSE_VEC, t, zv)? {
            out.push((m.s(), m.e(), R_VEC, K_VECTOR));
        }
        for (s, e, r, k) in out {
            sp.push((s, e, r));
            c[k] += 1;
        }
        Ok(())
    }
    fn dec_value(&self, ch: char) -> u32 {
        self.dec[&ch]
    }
    fn sev_adjacent(&self, t: &[char], z: &Zones, sp: &mut Spans, c: &mut [i64; 4]) -> Result<(), Fallback> {
        let mut out: Vec<(usize, usize, usize)> = Vec::new();
        for p in [ADJ_A, ADJ_B, ADJ_C] {
            let gn = self.gi(p, "n");
            for m in self.scan(p, t, z)? {
                let (ns, ne) = m.g(gn).unwrap();
                if self.search_slice(ADJ_VERSION, Self::sl(t, ns.saturating_sub(12), ns)) {
                    continue;
                }
                if p == ADJ_C {
                    if self.search_slice(INL_EPSS, Self::sl(t, m.s().saturating_sub(12), m.s())) {
                        continue;
                    }
                    // float(n.replace(",", ".")) <= 1.0, n being 10[.,]0 or \d[.,]\d with Unicode decimal digits
                    let g = &t[ns..ne];
                    let v10 = if g.len() == 4 { 100 } else { self.dec_value(g[0]) * 10 + self.dec_value(g[2]) };
                    if v10 <= 10 {
                        continue;
                    }
                }
                out.push((ns, ne, K_SCORE));
                if p != ADJ_C {
                    let (ss, se) = m.g(self.gi(p, "s")).unwrap();
                    out.push((ss, se, K_SEV));
                }
            }
        }
        for (s, e, k) in out {
            sp.push((s, e, R_MASK));
            c[k] += 1;
        }
        Ok(())
    }

    #[inline]
    fn lap(&self, i: usize, tk: &mut Instant) {
        let n = Instant::now();
        self.prof[i].fetch_add((n - *tk).as_nanos() as u64, Ordering::Relaxed);
        *tk = n;
    }
    fn spans_with(&self, t: &[char], ts: &str, z: Option<&(Vec<(usize, usize)>, Vec<(usize, usize)>, Vec<(usize, usize)>)>) -> Result<(Spans, [i64; 4]), Fallback> {
        let mut tk = Instant::now();
        let (zv, zs, zc): (Zones, Zones, Zones) = match z {
            Some((v, s, c)) => (Some(v.clone()), Some(s.clone()), Some(c.clone())),
            None => (None, None, None),
        };
        let mut c = [0i64; 4];
        let mut sp: Spans = Vec::new();
        self.vectors(t, &zv, &mut sp, &mut c)?;
        self.lap(1, &mut tk);
        self.tables(t, &zc, &mut sp, &mut c)?;
        self.lap(2, &mut tk);
        self.anchored_scores(t, ts, &zs, &mut sp, &mut c)?;
        self.lap(3, &mut tk);
        self.score_forms(t, &zs, &mut sp, &mut c)?;
        self.lap(4, &mut tk);
        self.severity_beside_scores(t, &mut sp, &mut c);
        self.lap(5, &mut tk);
        self.labeled_severity_and_columns(t, &zs, &mut sp, &mut c)?;
        self.lap(6, &mut tk);
        let cvss_in = if t.len() >= self.cfg.long { self.re2[RE2_CVSS_ANY].is_match(ts) } else { self.e.search(CVSS_ANY, t, 0, t.len(), false).is_some() };
        if cvss_in {
            for (s, e) in self.value_runs(t) {
                sp.push((s, e, R_MASK));
                c[K_TABLE] += 1;
            }
        }
        self.lap(7, &mut tk);
        self.more_forms(t, &zs, &zv, &mut sp, &mut c)?;
        self.lap(8, &mut tk);
        self.sev_adjacent(t, &zs, &mut sp, &mut c)?;
        self.lap(9, &mut tk);
        sp.sort();
        sp.dedup();
        Ok((sp, c))
    }
    fn full(&self, t: &[char], ts: &str) -> (Spans, [i64; 4]) {
        match self.spans_with(t, ts, None) {
            Ok(x) => x,
            Err(_) => unreachable!("the full-text path never falls back"),
        }
    }

    /// masker r4's mask_spans: long texts always zoned; short texts as the production masker
    pub fn mask_spans(&self, t: &[char], ts: &str) -> (Spans, [i64; 4], u8) {
        let n = t.len();
        if n >= self.cfg.long && n > self.cfg.full_scan_max {
            let mut tk = Instant::now();
            let z = self.zones(t, ts, None);
            self.lap(0, &mut tk);
            return match self.spans_with(t, ts, Some(&z)) {
                Ok((s, c)) => (s, c, 1),
                Err(_) => { let (s, c) = self.full(t, ts); (s, c, 3) }
            };
        }
        // production: low = text.lower(); full path when len(low) != len(text) or a char re.I folds unlike lower()
        let mut low: Vec<char> = Vec::with_capacity(n);
        let mut same_len = true;
        for &x in t {
            if x.is_ascii() {
                low.push(x.to_ascii_lowercase());
                continue;
            }
            match self.lower.get(&x) {
                Some(l) => {
                    let mut it = l.chars();
                    match (it.next(), it.next()) {
                        (Some(a), None) => low.push(a),
                        _ => { same_len = false; break; }
                    }
                }
                None => low.push(x),
            }
        }
        if n <= self.cfg.full_scan_max || !same_len || t.iter().any(|x| self.cfg.casefold_odd.contains(x)) {
            let (s, c) = self.full(t, ts);
            return (s, c, 2);
        }
        let mut tk = Instant::now();
        let z = self.zones(t, ts, Some(&low));
        self.lap(0, &mut tk);
        match self.spans_with(t, ts, Some(&z)) {
            Ok((s, c)) => (s, c, 0),
            Err(_) => { let (s, c) = self.full(t, ts); (s, c, 3) }
        }
    }

    /// masker r4 mask(text): production mask, then r2's residual pass. Returns (masked chars, counts, path)
    pub fn mask(&self, ts: &str) -> (Vec<char>, [i64; 4], u8) {
        let mut tk = Instant::now();
        let tv: Vec<char> = ts.chars().collect();
        let t = &tv[..];
        self.lap(12, &mut tk);
        let (spans, mut counts, path) = self.mask_spans(t, ts);
        let mut tk = Instant::now();
        let vec_s: Vec<char> = "[CVSS vector masked]".chars().collect();
        let mask_s: Vec<char> = "[masked]".chars().collect();
        let mut out: Vec<char> = Vec::with_capacity(t.len());
        if spans.is_empty() {
            out.extend_from_slice(t);
        } else {
            let mut pos = 0;
            for (s, e, r) in spans {
                if s < pos {
                    continue;
                }
                out.extend_from_slice(&t[pos..s]);
                out.extend_from_slice(if r == R_VEC { &vec_s } else { &mask_s });
                pos = e;
            }
            out.extend_from_slice(&t[pos..]);
        }
        self.lap(10, &mut tk);
        // r2 residual pass over the production output
        let mut res: Vec<(usize, usize, u8, u8)> = Vec::new(); // (s, e, rep, kind) kind: 0 score, 1 table_value, 2 vector (string order)
        let proj = cvss::project(&out);
        for (s, e) in self.scan.vector_runs(&out, &proj) {
            res.push((s, e, R_VEC, 2));
        }
        for (s, e) in self.scan.metric_values(&out, &proj) {
            res.push((s, e, R_MASK, 1));
        }
        let has_mask = memchr::memmem::find(&proj, b"[masked]").is_some();
        if has_mask {
            let gn = self.gi(PAIR, "n");
            for m in self.e.finditer(PAIR, &out, 0, out.len()) {
                let (s, e) = m.g(gn).unwrap();
                res.push((s, e, R_MASK, 0));
            }
        }
        if res.is_empty() {
            self.lap(11, &mut tk);
            return (out, counts, path);
        }
        res.sort();
        let mut o2: Vec<char> = Vec::with_capacity(out.len());
        let mut pos = 0;
        for (s, e, r, k) in res {
            if s < pos {
                continue;
            }
            o2.extend_from_slice(&out[pos..s]);
            o2.extend_from_slice(if r == R_VEC { &vec_s } else { &mask_s });
            pos = e;
            counts[match k { 0 => K_SCORE, 1 => K_TABLE, _ => K_VECTOR }] += 1;
        }
        o2.extend_from_slice(&out[pos..]);
        self.lap(11, &mut tk);
        (o2, counts, path)
    }
}
