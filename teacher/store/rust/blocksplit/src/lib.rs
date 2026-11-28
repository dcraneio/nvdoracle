//! blocksplit (2026-10-25): exact Rust version of build_base's
//!   SPLIT = re.compile(r"\n\n|(?=\bIndex: |@@ -\d|\bdiff --git )")
//!   spans(t)  -> [start, end) char spans of the whitespace-stripped, non-empty segments between SPLIT match starts
//!   h8(s)     -> int.from_bytes(blake2b(s.encode(), digest_size=8).digest(), "little", signed=True)
//! Character classes come from the running Python (Splitter(space, word, digit) range lists), so they match that
//! interpreter's Unicode database exactly: space = str.isspace (strip), word = isalnum or "_" (re \b), digit = isdecimal (re \d).
//! Python finditer semantics for this pattern: at each position "\n\n" is tried first (match, resume 2 later); otherwise the
//! zero-width lookahead (cut, resume 1 later; "\n\n" cannot start where the lookahead matched, so no same-position retry).
use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;
use pyo3::prelude::*;

struct Bits(Vec<u64>);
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
        Ok(Bits(v))
    }
    #[inline]
    fn has(&self, c: char) -> bool {
        let c = c as u32;
        (self.0[(c >> 6) as usize] >> (c & 63)) & 1 == 1
    }
}

fn h8b(b: &[u8]) -> i64 {
    let mut h = Blake2bVar::new(8).unwrap();
    h.update(b);
    let mut o = [0u8; 8];
    h.finalize_variable(&mut o).unwrap();
    i64::from_le_bytes(o)
}

#[pyclass(frozen)]
struct Splitter {
    space: Bits,
    word: Bits,
    digit: Bits,
}

impl Splitter {
    #[inline]
    fn bnd(&self, t: &str, i: usize) -> bool {
        // \b before a word char: true iff no previous char or previous char is not a word char
        match t[..i].chars().next_back() {
            None => true,
            Some(p) => !self.word.has(p),
        }
    }
    /// (byte, char) offsets of every SPLIT match start, then (len bytes, len chars)
    fn cuts(&self, t: &str) -> Vec<(usize, usize)> {
        let b = t.as_bytes();
        let n = b.len();
        let mut out = Vec::new();
        let (mut i, mut ci) = (0usize, 0usize);
        while i < n {
            let c = b[i];
            if c == b'\n' && i + 1 < n && b[i + 1] == b'\n' {
                out.push((i, ci));
                i += 2;
                ci += 2;
                continue;
            }
            let hit = match c {
                b'I' => b[i..].starts_with(b"Index: ") && self.bnd(t, i),
                b'd' => b[i..].starts_with(b"diff --git ") && self.bnd(t, i),
                b'@' => {
                    b[i..].starts_with(b"@@ -")
                        && match t[i + 4..].chars().next() {
                            Some(d) => self.digit.has(d),
                            None => false,
                        }
                }
                _ => false,
            };
            if hit {
                out.push((i, ci));
            }
            i += 1;
            if c >= 0x80 {
                while i < n && (b[i] & 0xC0) == 0x80 {
                    i += 1;
                }
            }
            ci += 1;
        }
        out.push((n, ci));
        out
    }
    /// (start chars, end chars, start bytes, end bytes) of the kept blocks
    fn spans4(&self, t: &str) -> Vec<(usize, usize, usize, usize)> {
        let mut out = Vec::new();
        let (mut pb, mut pc) = (0usize, 0usize);
        for (cb, cc) in self.cuts(t) {
            let seg = &t[pb..cb];
            let (mut lb, mut lc) = (0usize, 0usize);
            for ch in seg.chars() {
                if !self.space.has(ch) {
                    break;
                }
                lb += ch.len_utf8();
                lc += 1;
            }
            if lb < seg.len() {
                let (mut rb, mut rc) = (0usize, 0usize);
                for ch in seg[lb..].chars().rev() {
                    if !self.space.has(ch) {
                        break;
                    }
                    rb += ch.len_utf8();
                    rc += 1;
                }
                out.push((pc + lc, cc - rc, pb + lb, cb - rb));
            }
            pb = cb;
            pc = cc;
        }
        out
    }
}

#[pymethods]
impl Splitter {
    #[new]
    fn new(space: Vec<(u32, u32)>, word: Vec<(u32, u32)>, digit: Vec<(u32, u32)>) -> PyResult<Self> {
        Ok(Splitter { space: Bits::new(&space)?, word: Bits::new(&word)?, digit: Bits::new(&digit)? })
    }
    /// char offsets of SPLIT match starts (testing)
    fn cut_starts(&self, py: Python<'_>, t: &str) -> Vec<usize> {
        py.allow_threads(|| {
            let mut v: Vec<usize> = self.cuts(t).into_iter().map(|x| x.1).collect();
            v.pop();
            v
        })
    }
    /// spans(t) as a list of (start, end) char offsets (testing)
    fn spans(&self, py: Python<'_>, t: &str) -> Vec<(usize, usize)> {
        py.allow_threads(|| self.spans4(t).into_iter().map(|x| (x.0, x.1)).collect())
    }
    /// (starts, ends, block hashes, h8(t)) for one document
    fn split(&self, py: Python<'_>, t: &str) -> (Vec<i64>, Vec<i64>, Vec<i64>, i64) {
        py.allow_threads(|| {
            let sp = self.spans4(t);
            let b = t.as_bytes();
            let mut s = Vec::with_capacity(sp.len());
            let mut e = Vec::with_capacity(sp.len());
            let mut h = Vec::with_capacity(sp.len());
            for (sc, ec, sb, eb) in sp {
                s.push(sc as i64);
                e.push(ec as i64);
                h.push(h8b(&b[sb..eb]));
            }
            (s, e, h, h8b(b))
        })
    }
}

#[pyfunction]
fn h8(t: &str) -> i64 {
    h8b(t.as_bytes())
}

#[pymodule]
fn blocksplit(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Splitter>()?;
    m.add_function(wrap_pyfunction!(h8, m)?)?;
    m.add("FINGERPRINT_NOTE", "fingerprint = sha256 of src/lib.rs, recorded by blocksplit_py.py")?;
    Ok(())
}
