//! cvss_scan (cvss-scan-20261025/src/lib.rs, source fingerprint 6fbc96e1a8ba83c6) moved into this crate: the same scanner on a
//! code-point slice. One change, output-identical: values() counts the distinct labels within 1,500 characters with a sliding
//! window instead of the all-pairs loop (same window, same keys).
#[inline]
fn is_sp(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}
#[inline]
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

const KEYS: &[&str] = &[
    "AV", "AC", "AU", "C", "I", "A", "E", "RL", "RC", "CDP", "TD", "CR", "IR", "AR",
    "PR", "UI", "S", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
    "AT", "VC", "VI", "VA", "SC", "SI", "SA", "MAT", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA", "R", "V", "RE", "U",
    "Y", "H",
];
const CORE: &[&str] = &["AV", "AC", "PR", "UI", "AU", "AT", "S", "C", "I", "A", "VC", "VI", "VA", "SC", "SI", "SA"];
const STRONG: &[&str] = &["AV", "AC", "PR", "UI", "AU", "AT"];

struct Tok {
    start: usize,
    end: usize,
    key: [u8; 3],
    klen: u8,
    upper: bool,
}
impl Tok {
    fn key(&self) -> &str {
        std::str::from_utf8(&self.key[..self.klen as usize]).unwrap()
    }
}

fn token(t: &[char], i: usize) -> Option<Tok> {
    let n = t.len();
    if i > 0 && is_word(t[i - 1]) {
        return None;
    }
    let mut j = i;
    let mut key = [0u8; 3];
    let mut klen = 0usize;
    let mut upper = true;
    while j < n {
        let c = t[j];
        if c.is_ascii_alphabetic() {
            if klen == 3 {
                return None;
            }
            if c.is_ascii_lowercase() {
                upper = false;
            }
            key[klen] = c.to_ascii_uppercase() as u8;
            klen += 1;
            j += 1;
        } else if (c == ' ' || c == '\t') && klen > 0 && j + 1 < n && t[j + 1].is_ascii_alphabetic() {
            j += 1;
        } else {
            break;
        }
    }
    if klen == 0 || !KEYS.contains(&std::str::from_utf8(&key[..klen]).unwrap()) {
        return None;
    }
    while j < n && is_sp(t[j]) && t[j] != '\n' {
        j += 1;
    }
    if j >= n || t[j] != ':' {
        return None;
    }
    j += 1;
    while j < n && (t[j] == ' ' || t[j] == '\t') {
        j += 1;
    }
    let vs = j;
    while j < n && t[j].is_ascii_alphabetic() && j - vs < 2 {
        j += 1;
    }
    if j < n && is_word(t[j]) {
        return None;
    }
    let end = if j > vs { j } else { vs };
    Some(Tok { start: i, end, key, klen: klen as u8, upper })
}

fn after_sep(t: &[char], mut j: usize) -> Option<usize> {
    let n = t.len();
    while j < n && (t[j] == ' ' || t[j] == '\t') {
        j += 1;
    }
    if j >= n || t[j] != '/' {
        return None;
    }
    while j < n && (t[j] == '/' || t[j] == ' ' || t[j] == '\t') {
        j += 1;
    }
    Some(j)
}

/// positions where a token can start: every token is ASCII letters / spaces / tabs, then non-newline whitespace, then ":",
/// so a start lies in the stretch of such characters right before a colon (an exact candidate set; runs() checks the rest)
fn starts(t: &[char], proj: &[u8]) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    for c in memchr::memchr_iter(b':', proj) {
        let mut lo = c;
        while lo > 0 {
            let x = t[lo - 1];
            if x.is_ascii_alphabetic() || x == ' ' || x == '\t' || (is_sp(x) && x != '\n') {
                lo -= 1;
            } else {
                break;
            }
        }
        let from = match out.last() { Some(&l) if l >= lo => l + 1, _ => lo };
        for i in from..c {
            if t[i].is_ascii_alphabetic() {
                out.push(i);
            }
        }
    }
    out
}

fn runs(t: &[char], proj: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    for cand in starts(t, proj) {
        if cand < i {
            continue;
        }
        i = cand;
        {
        let first = match token(t, i) {
            Some(x) => x,
            None => {
                i += 1;
                continue;
            }
        };
        let mut toks = vec![first];
        loop {
            let last_end = toks.last().unwrap().end;
            match after_sep(t, last_end).and_then(|j| token(t, j)) {
                Some(x) => toks.push(x),
                None => break,
            }
        }
        let mut core: Vec<&str> = toks.iter().map(|x| x.key()).filter(|k| CORE.contains(k)).collect();
        core.sort();
        core.dedup();
        let strong = toks.iter().any(|x| STRONG.contains(&x.key()));
        let all_upper = toks.iter().all(|x| x.upper);
        let mut st: Vec<&str> = toks.iter().map(|x| x.key()).filter(|k| STRONG.contains(k)).collect();
        st.sort();
        st.dedup();
        let pair = toks.len() == 2 && st.len() == 2;
        if (toks.len() >= 3 && core.len() >= 2 && (strong || all_upper)) || pair {
            let (s, e) = (toks[0].start, toks.last().unwrap().end);
            out.push((s, e));
            i = e;
        } else {
            i += 1;
        }
        }
    }
    out
}

const PREFIXES: &[&[&str]] = &[&["vuln"], &["vulnerable", "system"], &["sub"], &["subsequent", "system"], &["subsequent"], &["product"]];
const LABELS: &[&[&str]] = &[
    &["attack", "vector"], &["access", "vector"], &["attack", "complexity"], &["access", "complexity"], &["attack", "requirements"],
    &["privileges", "required"], &["privilege", "required"], &["authentication"], &["user", "interaction"], &["scope"],
    &["confidentiality"], &["integrity"], &["availability"], &["automatable"],
];
const IMPACT_LABELS: &[&str] = &["confidentiality", "integrity", "availability"];
const VALUES: &[&[&str]] = &[
    &["adjacent", "network"], &["adjacent"], &["network"], &["local"], &["physical"], &["low"], &["high"], &["medium"], &["none"],
    &["required"], &["unchanged"], &["changed"], &["partial"], &["complete"], &["single"], &["multiple"], &["present"], &["passive"],
    &["active"], &["no"], &["yes"],
];

fn word_at(t: &[char], j: usize, w: &str) -> Option<usize> {
    let wb = w.as_bytes();
    if j + wb.len() > t.len() {
        return None;
    }
    for (k, b) in wb.iter().enumerate() {
        if t[j + k].to_ascii_lowercase() != *b as char {
            return None;
        }
    }
    Some(j + wb.len())
}
fn skip_join(t: &[char], mut j: usize) -> usize {
    while j < t.len() && (t[j] == '_' || t[j] == '-' || t[j] == ' ' || t[j] == '\t') {
        j += 1;
    }
    j
}
fn words_at(t: &[char], j: usize, ws: &[&str]) -> Option<usize> {
    let mut k = j;
    for (x, w) in ws.iter().enumerate() {
        if x > 0 {
            k = skip_join(t, k);
        }
        k = word_at(t, k, w)?;
    }
    Some(k)
}

/// first three letters of every prefix and label word: a field can only start with one of them (an exact early reject)
const STARTS: &[&str] = &["vul", "sub", "pro", "att", "acc", "pri", "aut", "use", "sco", "con", "int", "ava"];

fn field(t: &[char], i: usize) -> Option<(String, usize, usize, usize)> {
    let n = t.len();
    if i + 3 > n || !STARTS.iter().any(|s| s.chars().zip(&t[i..i + 3]).all(|(a, b)| b.to_ascii_lowercase() == a)) {
        return None;
    }
    if i > 0 && (is_word(t[i - 1]) && !(t[i - 1].is_ascii_lowercase() && t[i].is_ascii_uppercase())) {
        return None;
    }
    let mut j = i;
    let mut key = String::new();
    for p in PREFIXES {
        if let Some(k) = words_at(t, j, p) {
            let k2 = skip_join(t, k);
            if LABELS.iter().any(|l| words_at(t, k2, l).is_some()) {
                key.push_str(&p.join(""));
                key.push(' ');
                j = k2;
                break;
            }
        }
    }
    let mut best: Option<(usize, &[&str])> = None;
    for l in LABELS {
        if let Some(k) = words_at(t, j, l) {
            if best.map_or(true, |(bk, _)| k > bk) {
                best = Some((k, l));
            }
        }
    }
    let (mut k, l) = best?;
    key.push_str(&l.join(""));
    if IMPACT_LABELS.contains(&l[0]) {
        let k2 = skip_join(t, k);
        if let Some(k3) = word_at(t, k2, "impact") {
            k = k3;
        }
    }
    if k < n && t[k].is_ascii_alphanumeric() {
        return None;
    }
    while k < n && (t[k] == '"' || t[k] == '\'' || is_sp(t[k])) {
        k += 1;
    }
    if k < n && matches!(t[k], ':' | '=' | '|' | '-') {
        k += 1;
    }
    while k < n && (t[k] == '"' || t[k] == '\'' || is_sp(t[k])) {
        k += 1;
    }
    let mut vbest: Option<usize> = None;
    for v in VALUES {
        if let Some(e) = words_at(t, k, v) {
            if (e >= n || !is_word(t[e])) && vbest.map_or(true, |b| e > b) {
                vbest = Some(e);
            }
        }
    }
    let e = vbest?;
    Some((key, i, k, e))
}

fn values(t: &[char], proj: &[u8], ac_starts: &aho_corasick::AhoCorasick) -> Vec<(usize, usize)> {
    // field() succeeds only where one of STARTS begins (all start with a, c, i, p, u, s or v): visit those positions in order
    let mut pos: Vec<usize> = ac_starts.find_overlapping_iter(proj).map(|m| m.start()).collect();
    pos.sort_unstable();
    pos.dedup();
    let mut cands: Vec<(String, usize, usize, usize)> = Vec::new();
    let mut i = 0;
    for p in pos {
        if p < i {
            continue;
        }
        if let Some(f) = field(t, p) {
            i = f.3;
            cands.push(f);
        } else {
            i = p + 1;
        }
    }
    // for each candidate: distinct keys among candidates at positions within 1,500 either side (positions increase)
    let mut out = Vec::new();
    let (mut lo, mut hi) = (0usize, 0usize);
    let mut cnt: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for x in 0..cands.len() {
        let pos = cands[x].1;
        while hi < cands.len() && cands[hi].1 <= pos + 1500 {
            *cnt.entry(cands[hi].0.as_str()).or_insert(0) += 1;
            hi += 1;
        }
        while lo < hi && cands[lo].1 + 1500 < pos {
            let k = cands[lo].0.as_str();
            let e = cnt.get_mut(k).unwrap();
            *e -= 1;
            if *e == 0 {
                cnt.remove(k);
            }
            lo += 1;
        }
        if cnt.len() >= 3 {
            out.push((cands[x].2, cands[x].3));
        }
    }
    out
}

/// one byte per code point: the ASCII byte, or 0x80 for anything else (byte offsets == code-point offsets)
pub fn project(t: &[char]) -> Vec<u8> {
    t.iter().map(|&c| if c.is_ascii() { c as u8 } else { 0x80 }).collect()
}

pub struct Scan {
    words: aho_corasick::AhoCorasick,
    starts: aho_corasick::AhoCorasick,
}
impl Scan {
    pub fn new() -> Scan {
        let ci = |w: &[&str]| aho_corasick::AhoCorasick::builder().ascii_case_insensitive(true).build(w).unwrap();
        Scan {
            words: ci(&["vector", "complexity", "requirement", "privilege", "interaction", "scope", "confidential", "integrity", "availab", "authentic", "automatable"]),
            starts: ci(STARTS),
        }
    }
    pub fn vector_runs(&self, t: &[char], proj: &[u8]) -> Vec<(usize, usize)> {
        if memchr::memchr(b':', proj).is_none() || memchr::memchr(b'/', proj).is_none() {
            return Vec::new();
        }
        runs(t, proj)
    }
    pub fn metric_values(&self, t: &[char], proj: &[u8]) -> Vec<(usize, usize)> {
        // "any of the words in t.to_ascii_lowercase()": non-ASCII chars never match an ASCII word, so the projection is exact
        if !self.words.is_match(proj) {
            return Vec::new();
        }
        values(t, proj, &self.starts)
    }
}
