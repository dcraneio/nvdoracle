//! maskrs (2026-10-25): the teacher-view masker r4 as one Rust call per text (masker r5 = this kernel).
mod cvss;
mod engine;
mod masker;
use engine::{Bits, Engine};
use masker::{Cfg, Masker};
use pyo3::prelude::*;
use std::collections::HashMap;

#[pyclass(frozen)]
struct Kernel {
    m: Masker,
}

fn chars(v: &serde_json::Value) -> Vec<Vec<char>> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().chars().collect()).collect()
}

#[pymethods]
impl Kernel {
    #[new]
    fn new(progs_json: String, tables: Vec<Vec<(u32, u32)>>, w: usize, pysp: usize, dtab: usize, lower: Vec<(u32, String)>, dec: Vec<(u32, u32)>,
           cfg_json: String, re2: Vec<String>) -> PyResult<Self> {
        let err = |e: String| pyo3::exceptions::PyValueError::new_err(e);
        let tabs: Vec<Bits> = tables.iter().map(|r| Bits::new(r)).collect();
        let e = Engine::new(tabs, w, &progs_json).map_err(err)?;
        let c: serde_json::Value = serde_json::from_str(&cfg_json).map_err(|x| err(x.to_string()))?;
        let u = |k: &str| c[k].as_u64().unwrap() as usize;
        let cfg = Cfg {
            score_words: chars(&c["score_words"]), sev_words: chars(&c["sev_words"]), label_words: chars(&c["label_words"]),
            versions: c["versions"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect(),
            casefold_odd: chars(&c["casefold_odd"]).into_iter().map(|v| v[0]).collect(),
            long: u("long"), full_scan_max: u("full_scan_max"), zone_margin: u("zone_margin"), score_win: u("score_win"),
            near_cvss: u("near_cvss"), after_vec: u("after_vec"), sev_win: u("sev_win"), table_win: u("table_win"),
            window: u("window"), min_labels: u("min_labels"),
        };
        let lower: HashMap<char, String> = lower.into_iter().filter_map(|(k, v)| char::from_u32(k).map(|c| (c, v))).collect();
        let dec: HashMap<char, u32> = dec.into_iter().filter_map(|(k, v)| char::from_u32(k).map(|c| (c, v))).collect();
        Ok(Kernel { m: Masker::new(e, cfg, pysp, dtab, lower, dec, re2).map_err(err)? })
    }
    /// masker r4 mask(text) -> (masked text, [vector, table_value, score, severity], path: 0 short zones, 1 long zones,
    /// 2 production full path, 3 zone fallback)
    fn mask(&self, py: Python<'_>, text: &str) -> (String, Vec<i64>, u8) {
        py.allow_threads(|| {
            let (o, c, p) = self.m.mask(text);
            (o.into_iter().collect(), c.to_vec(), p)
        })
    }
    /// test hook: Pattern.finditer(text, pos, endpos) -> every group span of every match
    fn finditer(&self, py: Python<'_>, pi: usize, text: &str, pos: usize, endpos: usize) -> Vec<Vec<Option<(usize, usize)>>> {
        py.allow_threads(|| {
            let t: Vec<char> = text.chars().collect();
            let ng = self.m.e.progs[pi].ngroups;
            self.m.e.finditer(pi, &t, pos, endpos).iter().map(|m| (0..=ng).map(|g| m.g(g)).collect()).collect()
        })
    }
    /// test hook: Pattern.match(text, pos) / fullmatch(text) group-0 span
    fn match_at(&self, pi: usize, text: &str, pos: usize) -> Option<(usize, usize)> {
        let t: Vec<char> = text.chars().collect();
        self.m.e.match_at(pi, &t, pos, t.len()).map(|m| (m.s(), m.e()))
    }
    fn fullmatch(&self, pi: usize, text: &str) -> bool {
        let t: Vec<char> = text.chars().collect();
        self.m.e.fullmatch(pi, &t)
    }
    /// summed nanoseconds per phase since the last reset: zones, vectors, tables, anchored, forms, sev_beside, labeled, value_runs,
    /// more_forms, adjacent, sort+assembly, residual pass, decode
    fn prof(&self, reset: bool) -> Vec<u64> {
        self.m.prof.iter().map(|a| if reset { a.swap(0, std::sync::atomic::Ordering::Relaxed) } else { a.load(std::sync::atomic::Ordering::Relaxed) }).collect()
    }
    /// test hook: nanoseconds of each long-text RE2 trigger scan on text (AV, CVSS, SCORE, SEVDEC, LABEL, CVSS_ANY)
    fn re2_time(&self, text: &str) -> Vec<u64> {
        self.m.re2.iter().map(|r| { let t0 = std::time::Instant::now(); let _ = masker::re_spans(r, text); t0.elapsed().as_nanos() as u64 }).collect()
    }
    /// test hook: nanoseconds of the residual pass pieces on text (vector_runs, metric_values: prefilter, values; has "[masked]")
    fn residual_time(&self, text: &str) -> Vec<u64> {
        let t: Vec<char> = text.chars().collect();
        let t0 = std::time::Instant::now();
        let proj = cvss::project(&t);
        let _ = self.m.scan.vector_runs(&t, &proj);
        let t1 = std::time::Instant::now();
        let _ = self.m.scan.metric_values(&t, &proj);
        let t2 = std::time::Instant::now();
        let _ = memchr::memmem::find(&proj, b"[masked]").is_some();
        let t3 = std::time::Instant::now();
        vec![(t1 - t0).as_nanos() as u64, (t2 - t1).as_nanos() as u64, (t3 - t2).as_nanos() as u64]
    }
    fn names(&self) -> Vec<String> {
        self.m.e.progs.iter().map(|p| p.name.clone()).collect()
    }
}

#[pymodule]
fn maskrs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Kernel>()?;
    Ok(())
}
