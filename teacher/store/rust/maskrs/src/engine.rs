//! A backtracking matcher that runs Python's parsed regular expressions (re._parser output, converted by maskrs_py.py)
//! with sre's semantics: alternatives tried in order, greedy/lazy repeats with backtracking, groups (last iteration wins,
//! restored on backtrack), lookahead/lookbehind (fixed width), \b/\B with Python's \w, ^ $ \A \Z, and the pos/endpos rules
//! of Pattern.search/match/fullmatch/finditer (the string ends at endpos for everything; lookbehind and \b see before pos;
//! ^ and \A only at 0). Character sets and case-insensitive literals are tables computed by Python's own re module.
use serde_json::Value;
use std::cell::RefCell;

pub struct Bits(Vec<u64>, u128);
impl Bits {
    pub fn new(r: &[(u32, u32)]) -> Bits {
        let mut v = vec![0u64; 0x110000 / 64];
        for &(lo, hi) in r {
            for c in lo..=hi.min(0x10FFFF) {
                v[(c >> 6) as usize] |= 1u64 << (c & 63);
            }
        }
        let a = (v[0] as u128) | ((v[1] as u128) << 64);
        Bits(v, a)
    }
    pub fn union(bs: &[&Bits]) -> Bits {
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
    pub fn has(&self, c: char) -> bool {
        let c = c as u32;
        if c < 128 {
            (self.1 >> c) & 1 == 1
        } else {
            (self.0[(c >> 6) as usize] >> (c & 63)) & 1 == 1
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    Beginning,
    End,
    Boundary,
    NonBoundary,
    BeginningString,
    EndString,
}

pub enum Node {
    Set(usize),
    Branch(Vec<Vec<Node>>, Vec<Option<usize>>), // alternatives, and the first-character table of each (index into Engine.firsts)
    Rep { min: usize, max: usize, greedy: bool, body: Vec<Node>, single: Option<usize> },
    Group(i32, Vec<Node>),
    At(At),
    Assert { ahead: bool, neg: bool, width: usize, body: Vec<Node> },
}

pub const NG: usize = 16;
pub type Caps = [(u32, u32); NG];
pub const UNSET: (u32, u32) = (u32::MAX, u32::MAX);

pub struct Prog {
    pub name: String,
    pub seq: Vec<Node>,
    pub ngroups: usize,
    pub first: Option<Bits>,
    pub names: Vec<(String, usize)>,
}

#[derive(Clone, Debug)]
pub struct M {
    pub caps: Caps,
}
impl M {
    #[inline]
    pub fn s(&self) -> usize {
        self.caps[0].0 as usize
    }
    #[inline]
    pub fn e(&self) -> usize {
        self.caps[0].1 as usize
    }
    #[inline]
    pub fn g(&self, i: usize) -> Option<(usize, usize)> {
        let c = self.caps[i];
        if c == UNSET { None } else { Some((c.0 as usize, c.1 as usize)) }
    }
}

pub struct Engine {
    pub tabs: Vec<Bits>,
    pub w: usize,
    pub progs: Vec<Prog>,
    pub firsts: Vec<Bits>,
}

/// fill every Branch with the first-character table of each alternative (None when the alternative can match empty): an
/// alternative is tried only where its first consumed character can be (a necessary condition, so the matches are unchanged)
fn annotate(seq: &mut [Node], tabs: &[Bits], firsts: &mut Vec<Bits>) {
    for n in seq.iter_mut() {
        match n {
            Node::Branch(alts, fs) => {
                fs.clear();
                for a in alts.iter_mut() {
                    annotate(a, tabs, firsts);
                    let mut ids = Vec::new();
                    if first_of(a, &mut ids) {
                        fs.push(None);
                    } else {
                        firsts.push(Bits::union(&ids.iter().map(|&i| &tabs[i]).collect::<Vec<_>>()));
                        fs.push(Some(firsts.len() - 1));
                    }
                }
            }
            Node::Rep { body, .. } | Node::Group(_, body) | Node::Assert { body, .. } => annotate(body, tabs, firsts),
            _ => {}
        }
    }
}

struct Cx<'a> {
    t: &'a [char],
    end: usize,
}

fn parse_seq(v: &Value) -> Result<Vec<Node>, String> {
    v.as_array().ok_or("seq not array")?.iter().map(parse_node).collect()
}

fn parse_node(v: &Value) -> Result<Node, String> {
    let a = v.as_array().ok_or("node not array")?;
    let k = a[0].as_str().ok_or("node kind")?;
    Ok(match k {
        "set" => Node::Set(a[1].as_u64().ok_or("set id")? as usize),
        "branch" => Node::Branch(a[1].as_array().ok_or("branch")?.iter().map(parse_seq).collect::<Result<_, _>>()?, Vec::new()),
        "rep" => {
            let body = parse_seq(&a[4])?;
            let single = if body.len() == 1 { if let Node::Set(id) = body[0] { Some(id) } else { None } } else { None };
            let max = a[2].as_i64().ok_or("max")?;
            Node::Rep { min: a[1].as_u64().ok_or("min")? as usize, max: if max < 0 { usize::MAX } else { max as usize },
                        greedy: a[3].as_bool().ok_or("greedy")?, body, single }
        }
        "group" => Node::Group(a[1].as_i64().ok_or("gid")? as i32, parse_seq(&a[2])?),
        "at" => Node::At(match a[1].as_str().ok_or("at")? {
            "AT_BEGINNING" => At::Beginning,
            "AT_END" => At::End,
            "AT_BOUNDARY" => At::Boundary,
            "AT_NON_BOUNDARY" => At::NonBoundary,
            "AT_BEGINNING_STRING" => At::BeginningString,
            "AT_END_STRING" => At::EndString,
            x => return Err(format!("unsupported AT {}", x)),
        }),
        "assert" => Node::Assert { ahead: a[1].as_i64().ok_or("dir")? == 1, neg: a[2].as_bool().ok_or("neg")?,
                                   width: a[3].as_u64().ok_or("width")? as usize, body: parse_seq(&a[4])? },
        x => return Err(format!("unsupported node {}", x)),
    })
}

/// (first-character table ids, nullable): the characters a match of seq can start with
fn first_of(seq: &[Node], acc: &mut Vec<usize>) -> bool {
    for n in seq {
        match n {
            Node::Set(id) => {
                acc.push(*id);
                return false;
            }
            Node::At(_) | Node::Assert { .. } => {}
            Node::Group(_, b) => {
                if !first_of(b, acc) {
                    return false;
                }
            }
            Node::Branch(alts, _) => {
                let mut nullable = false;
                for a in alts {
                    if first_of(a, acc) {
                        nullable = true;
                    }
                }
                if !nullable {
                    return false;
                }
            }
            Node::Rep { min, body, .. } => {
                let nb = first_of(body, acc);
                if *min > 0 && !nb {
                    return false;
                }
            }
        }
    }
    true
}

impl Engine {
    pub fn new(tabs: Vec<Bits>, w: usize, progs_json: &str) -> Result<Engine, String> {
        let v: Value = serde_json::from_str(progs_json).map_err(|e| e.to_string())?;
        let mut progs = Vec::new();
        let mut firsts = Vec::new();
        for p in v.as_array().ok_or("progs")? {
            let mut seq = parse_seq(&p["seq"])?;
            annotate(&mut seq, &tabs, &mut firsts);
            let ngroups = p["ngroups"].as_u64().ok_or("ngroups")? as usize;
            if ngroups + 1 > NG {
                return Err(format!("too many groups in {}", p["name"]));
            }
            let mut ids = Vec::new();
            let nullable = first_of(&seq, &mut ids);
            let first = if nullable { None } else { Some(Bits::union(&ids.iter().map(|&i| &tabs[i]).collect::<Vec<_>>())) };
            let names = p["names"].as_object().ok_or("names")?.iter().map(|(k, v)| (k.clone(), v.as_u64().unwrap() as usize)).collect();
            progs.push(Prog { name: p["name"].as_str().unwrap_or("").to_string(), seq, ngroups, first, names });
        }
        Ok(Engine { tabs, w, progs, firsts })
    }

    pub fn gid(&self, prog: usize, name: &str) -> usize {
        self.progs[prog].names.iter().find(|(k, _)| k == name).map(|(_, v)| *v).unwrap_or_else(|| panic!("group {} in {}", name, self.progs[prog].name))
    }

    #[inline]
    fn word(&self, c: char) -> bool {
        self.tabs[self.w].has(c)
    }

    fn at(&self, cx: &Cx, a: At, p: usize) -> bool {
        match a {
            At::Beginning | At::BeginningString => p == 0,
            At::EndString => p == cx.end,
            At::End => p == cx.end || (p + 1 == cx.end && cx.t[p] == '\n'),
            At::Boundary | At::NonBoundary => {
                if cx.end == 0 {
                    return false;
                }
                let x = p > 0 && self.word(cx.t[p - 1]);
                let y = p < cx.end && self.word(cx.t[p]);
                (x != y) == (a == At::Boundary)
            }
        }
    }

    fn m(&self, cx: &Cx, seq: &[Node], i: usize, p: usize, caps: &mut Caps, k: &dyn Fn(usize, &mut Caps) -> bool) -> bool {
        stacker::maybe_grow(128 * 1024, 8 * 1024 * 1024, || self.m1(cx, seq, i, p, caps, k))
    }

    fn m1(&self, cx: &Cx, seq: &[Node], i0: usize, p0: usize, caps: &mut Caps, k: &dyn Fn(usize, &mut Caps) -> bool) -> bool {
        // single characters and anchors in a row are matched in a loop; recursion only for the constructs that backtrack
        let (mut i, mut p) = (i0, p0);
        loop {
            if i == seq.len() {
                return k(p, caps);
            }
            match &seq[i] {
                Node::Set(id) => {
                    if p < cx.end && self.tabs[*id].has(cx.t[p]) {
                        i += 1;
                        p += 1;
                    } else {
                        return false;
                    }
                }
                Node::At(a) => {
                    if self.at(cx, *a, p) {
                        i += 1;
                    } else {
                        return false;
                    }
                }
                _ => break,
            }
        }
        match &seq[i] {
            Node::Set(_) | Node::At(_) => unreachable!(),
            Node::Branch(alts, fs) => {
                let ch = if p < cx.end { Some(cx.t[p]) } else { None };
                for (alt, f) in alts.iter().zip(fs.iter()) {
                    if let Some(fi) = f {
                        match ch {
                            Some(c) if self.firsts[*fi].has(c) => {}
                            _ => continue,
                        }
                    }
                    let save = *caps;
                    if self.m(cx, alt, 0, p, caps, &|q, c| self.m(cx, seq, i + 1, q, c, k)) {
                        return true;
                    }
                    *caps = save;
                }
                false
            }
            Node::Group(g, body) => {
                let g = *g;
                self.m(cx, body, 0, p, caps, &|q, c| {
                    if g < 0 {
                        return self.m(cx, seq, i + 1, q, c, k);
                    }
                    let old = c[g as usize];
                    c[g as usize] = (p as u32, q as u32);
                    if self.m(cx, seq, i + 1, q, c, k) {
                        true
                    } else {
                        c[g as usize] = old;
                        false
                    }
                })
            }
            Node::Assert { ahead, neg, width, body } => {
                let ok = if *ahead {
                    let mut c2 = *caps;
                    self.m(cx, body, 0, p, &mut c2, &|_, _| true)
                } else if p < *width {
                    false
                } else {
                    let mut c2 = *caps;
                    let target = p;
                    self.m(cx, body, 0, p - width, &mut c2, &|q, _| q == target)
                };
                ok != *neg && self.m(cx, seq, i + 1, p, caps, k)
            }
            Node::Rep { min, max, greedy, body, single } => {
                if let Some(id) = single {
                    let tab = &self.tabs[*id];
                    let lim = (*max).min(cx.end.saturating_sub(p));
                    let mut n = 0;
                    while n < lim && tab.has(cx.t[p + n]) {
                        n += 1;
                    }
                    if n < *min {
                        return false;
                    }
                    if *greedy {
                        let mut j = n;
                        loop {
                            if self.m(cx, seq, i + 1, p + j, caps, k) {
                                return true;
                            }
                            if j == *min {
                                return false;
                            }
                            j -= 1;
                        }
                    } else {
                        for j in *min..=n {
                            if self.m(cx, seq, i + 1, p + j, caps, k) {
                                return true;
                            }
                        }
                        false
                    }
                } else {
                    self.rep(cx, body, *min, *max, *greedy, 0, p, caps, &|q, c| self.m(cx, seq, i + 1, q, c, k))
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rep(&self, cx: &Cx, body: &[Node], min: usize, max: usize, greedy: bool, count: usize, p: usize, caps: &mut Caps,
           k: &dyn Fn(usize, &mut Caps) -> bool) -> bool {
        let more = |c: &mut Caps| -> bool {
            count < max && self.m(cx, body, 0, p, c, &|q, c2| q != p && self.rep(cx, body, min, max, greedy, count + 1, q, c2, k))
        };
        if greedy {
            let save = *caps;
            if more(caps) {
                return true;
            }
            *caps = save;
            count >= min && k(p, caps)
        } else {
            if count >= min {
                let save = *caps;
                if k(p, caps) {
                    return true;
                }
                *caps = save;
            }
            more(caps)
        }
    }

    /// one attempt at start s; full = the match must end at endpos; no_empty = an empty match is refused
    fn attempt(&self, prog: &Prog, cx: &Cx, s: usize, full: bool, no_empty: bool) -> Option<M> {
        let res: RefCell<Option<Caps>> = RefCell::new(None);
        let mut caps: Caps = [UNSET; NG];
        let ok = self.m(cx, &prog.seq, 0, s, &mut caps, &|q, c| {
            if (full && q != cx.end) || (no_empty && q == s) {
                return false;
            }
            let mut c2 = *c;
            c2[0] = (s as u32, q as u32);
            *res.borrow_mut() = Some(c2);
            true
        });
        if ok { res.into_inner().map(|caps| M { caps }) } else { None }
    }

    pub fn search(&self, pi: usize, t: &[char], pos: usize, endpos: usize, no_empty_at_pos: bool) -> Option<M> {
        let prog = &self.progs[pi];
        let end = endpos.min(t.len());
        let cx = Cx { t, end };
        let mut s = pos;
        while s <= end {
            if let Some(f) = &prog.first {
                if s >= end || !f.has(t[s]) {
                    s += 1;
                    continue;
                }
            }
            if let Some(m) = self.attempt(prog, &cx, s, false, no_empty_at_pos && s == pos) {
                return Some(m);
            }
            s += 1;
        }
        None
    }

    pub fn match_at(&self, pi: usize, t: &[char], pos: usize, endpos: usize) -> Option<M> {
        let prog = &self.progs[pi];
        let end = endpos.min(t.len());
        if pos > end {
            return None;
        }
        self.attempt(prog, &Cx { t, end }, pos, false, false)
    }

    pub fn fullmatch(&self, pi: usize, t: &[char]) -> bool {
        let prog = &self.progs[pi];
        self.attempt(prog, &Cx { t, end: t.len() }, 0, true, false).is_some()
    }

    /// Pattern.finditer(t, pos, endpos) as a list
    pub fn finditer(&self, pi: usize, t: &[char], pos: usize, endpos: usize) -> Vec<M> {
        let mut out = Vec::new();
        self.each(pi, t, pos, endpos, &mut |m| {
            out.push(m.clone());
            true
        });
        out
    }

    /// calls f for each finditer match until f returns false
    pub fn each(&self, pi: usize, t: &[char], pos: usize, endpos: usize, f: &mut dyn FnMut(&M) -> bool) {
        let end = endpos.min(t.len());
        let mut p = pos;
        let mut no_empty = false;
        while p <= end {
            match self.search(pi, t, p, end, no_empty) {
                Some(m) => {
                    if !f(&m) {
                        return;
                    }
                    no_empty = m.e() == m.s();
                    p = m.e();
                }
                None => return,
            }
        }
    }
}
