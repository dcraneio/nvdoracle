"""Independent leakage scan of a rendered teacher view (2026-10-25). Shares no patterns or code with mask_vectors.py or
leak_audit.py: every class below is written fresh, broad on purpose (case-insensitive, any spacing, no reliance on a leading "AV:"),
and run over every section text and every packet description of the view. Unit: CVE packets (also sections). Classes:
  vector_core        AC:x/(PR|Au|AT):x anywhere -- the middle of every CVSS v2/v3/v4 vector, so it catches full, truncated
                     ("V:N/AC:..."), lower-case and RVSS vectors alike
  vector_v3 / vector_v2 / vector_v4   full heads of each version, any case and spacing (diagnostic split of vector_core)
  vector_no_av       vector_core present with no "AV:" anywhere in the same text (truncated forms)
  vector_lowercase   a vector head written with lower-case metric names
  rvss               the word "RVSS" (robotics scoring)
  cia_run            C:x/I:x/A:x (v2/v3) or VC:x/VI:x/VA:x (v4) impact runs
  url_encoded_vector AV%3A.../AC%3A
  calculator_link    CVSS calculator URLs (first.org, nvd.nist.gov vuln-metrics, other calculators)
  metric_words_3     >= 3 distinct CVSS metrics written out with a value (Attack Vector: Network, Privileges Required: None, ...)
  metric_words_2     >= 2 of them (broader)
  json_fields        JSON-style CVSS keys (baseScore, baseSeverity, attackVector, vectorString, cvssV3, cvss_score, ...)
  score_severity     a 0-10 score directly followed by a severity word ("9.8 Critical", "7.5 (High)")
  severity_after_anchor  a severity word within 20 characters after cvss/severity/rating/rated/risk (broad)
  score_after_anchor a 0-10 number within 30 characters after cvss/score/severity/rating, CVSS version numbers right after "CVSS"
                     excluded (broad; candidates)
  nvd_vector         NVD's own v3.1 vector for that CVE, from AC: on, in the whitespace-free lower-cased text
  nvd_score          NVD's own v3.1 base score (computed here from its vector) within 40 characters after a score anchor
Writes OUT/leak_scan.json (counts: sections, packets, packets by split) and OUT/samples.jsonl (up to 40 per class).
  python teacher/leak_scan.py VIEW_DIR NVD_STAGE2 OUT_DIR [THREADS] [--strong]
--strong (2026-10-25, the leak audit's added stage): only the classes that are leaks by themselves -- vector_core,
vector_v2/v3/v4, vector_no_av, vector_lowercase, cia_run, url_encoded_vector, metric_words_3, nvd_vector, nvd_score -- and no
broad score/severity classes (their per-text Python pass is most of the full scan's time).
As a library (2026-10-25, one module): the class definitions below, STRONG_CLASSES, HAS_AV_RX, VLOW_RX, NVD_SCORE_CANDIDATE,
score_hits and base31 are what the teacher store's merged leak audit (teacher/store/audit_layer.py) runs."""
import gzip, json, math, os, re, sys, time

import duckdb

S = r"\s*"
def kv(k, v): return S.join(k) + S + ":" + S + v
CLASSES = {
    "vector_core": kv("ac", "[lhm]") + S + "/" + S + "(?:" + S.join("pr") + "|" + S.join("au") + "|" + S.join("at") + ")" + S + ":" + S + "[nlhmsp]",
    "vector_v3": kv("av", "[nalp]") + S + "/" + S + kv("ac", "[lh]") + S + "/" + S + kv("pr", "[nlh]"),
    "vector_v2": kv("av", "[lan]") + S + "/" + S + kv("ac", "[hml]") + S + "/" + S + kv("au", "[msn]"),
    "vector_v4": kv("av", "[nalp]") + S + "/" + S + kv("ac", "[lh]") + S + "/" + S + kv("at", "[np]"),
    "rvss": r"(?:^|[^a-z0-9])rvss(?:[^a-z0-9]|$)",
    "cia_run": r"(?:^|[^a-z])(?:" + kv("c", "[hlnpc]") + S + "/" + S + kv("i", "[hlnpc]") + S + "/" + S + kv("a", "[hlnpc]") + "|" +
               kv("vc", "[hln]") + S + "/" + S + kv("vi", "[hln]") + S + "/" + S + kv("va", "[hln]") + ")",
    "url_encoded_vector": r"av%3a[a-z]{1,2}%2fac%3a",
    "calculator_link": r"first\.org/cvss/(?:v[234]\.[01]/)?calculator|nvd\.nist\.gov/vuln-metrics/cvss|cvss[-_ ]?calculator|calculator\?vector",
    "json_fields": r"[\"']?(?:basescore|base_score|baseseverity|base_severity|attackvector|attack_vector|attackcomplexity|attack_complexity|"
                   r"privilegesrequired|privileges_required|userinteraction|user_interaction|confidentialityimpact|integrityimpact|"
                   r"availabilityimpact|vectorstring|vector_string|cvssv3|cvss_v3|cvssv2|cvss_v2|cvssv4|cvss_v4|cvss_score|cvssscore)[\"']?\s*[:=]",
    "score_severity": r"(?:^|[^0-9.])(?:10(?:\.0)?|[0-9]\.[0-9])\s*[\(\[/|-]?\s*(?:critical|high|medium|moderate|low)(?:[^a-z]|$)",
    "severity_after_anchor": r"(?:cvss|severity|rating|rated|risk)[^a-z\n]{0,20}(?:critical|high|medium|moderate|low)(?:[^a-z]|$)",
}

SEP = r"[\s\"']*[:=|\-]?[\s\"']*"
WORDS = {"av": r"(?:attack|access)\s*vector" + SEP + r"(?:network|adjacent|local|physical)",
         "ac": r"(?:attack|access)\s*complexity" + SEP + r"(?:low|high|medium)",
         "pr": r"privileges?\s*required" + SEP + r"(?:none|low|high)",
         "ui": r"user\s*interaction" + SEP + r"(?:none|required|passive|active)",
         "s": r"(?:^|[^a-z])scope" + SEP + r"(?:unchanged|changed)",
         "c": r"confidentiality(?:\s*impact)?" + SEP + r"(?:high|low|none|partial|complete)",
         "i": r"integrity(?:\s*impact)?" + SEP + r"(?:high|low|none|partial|complete)",
         "a": r"availability(?:\s*impact)?" + SEP + r"(?:high|low|none|partial|complete)"}

ANCH = re.compile(r"\b(cvss|base\s*score|score|severity|rating)([^0-9\n]{0,30}?)(?<![A-Za-z_])(10(?:\.0)?|[0-9]\.[0-9]|[0-9])(?![0-9.]|[A-Za-z])", re.I)
def score_hits(text):
    out = []
    for m in ANCH.finditer(text):
        if m.group(1).lower() == "cvss" and re.fullmatch(r"\s*[:v]?\s*", m.group(2) or "") and m.group(3) in ("2", "3", "4", "2.0", "3.0", "3.1", "4.0"):
            continue
        out.append(m)
    return out

W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44}, "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}
PRW = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
def roundup(x):  # CVSS v3.1 spec, Appendix A
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0
def base31(vec):
    m = dict(p.split(":") for p in vec.split("/")[1:])
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    imp = 6.42 * iss if m["S"] == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    ex = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PRW[m["S"]][m["PR"]] * W["UI"][m["UI"]]
    return 0.0 if imp <= 0 else (roundup(min(imp + ex, 10)) if m["S"] == "U" else roundup(min(1.08 * (imp + ex), 10)))


STRONG_CLASSES = ["vector_core", "vector_v3", "vector_v2", "vector_v4", "cia_run", "url_encoded_vector"]
HAS_AV_SQL = "strpos(text, 'AV:') > 0 OR regexp_matches(text, '(?i)a\\s*v\\s*:')"   # has_av, as the scan computes it
HAS_AV_RX = "(?i)a\\s*v\\s*:"
VLOW_RX = ("(?:av|Av|aV)\\s*:\\s*[A-Za-z]{1,2}\\s*/\\s*[Aa][Cc]\\s*:|[Aa][Vv]\\s*:\\s*[A-Za-z]{1,2}\\s*/\\s*(?:ac|Ac|aC)\\s*:")  # vector_lowercase
NVD_SCORE_CANDIDATE = "(?i)(cvss|score|severity|rating)[^0-9\\n]{0,40}"   # + the NVD score, dots escaped


def q(p):
    return p.replace("'", "''")  # SQL string literal


def main(argv):
    strong_only = "--strong" in argv
    argv = [x for x in argv if x != "--strong"]
    view, nvd, out = argv[:3]
    th = int(argv[3]) if len(argv) > 3 else 46
    classes = {k: v for k, v in CLASSES.items() if k in STRONG_CLASSES} if strong_only else CLASSES
    os.makedirs(out, exist_ok=True); t0 = time.time()
    lim = os.environ.get("SCAN_LIMIT")  # development only
    con = duckdb.connect(); con.execute(f"SET threads={th}; SET memory_limit='150GB'")
    con.execute(f"""CREATE TABLE t AS SELECT * FROM (
        SELECT s.cve, p.split, s.stage, s.url, s.text FROM read_parquet('{view}/sections_view.parquet') s JOIN read_parquet('{view}/packets_view.parquet') p USING (pidx)
        UNION ALL SELECT cve, split, 'description' AS stage, NULL AS url, description AS text FROM read_parquet('{view}/packets_view.parquet'))""" + (f" ORDER BY hash(cve || stage || coalesce(url, '')) LIMIT {lim}" if lim else ""))
    n_sec, n_pk = con.execute("SELECT count(*), count(DISTINCT cve) FROM t").fetchone()
    cols = [f"regexp_matches(text, '(?i){q(p)}') AS {k}" for k, p in classes.items()] + [f"regexp_matches(text, '(?i){q(p)}') AS w_{k}" for k, p in WORDS.items()]
    con.execute(f"CREATE TABLE f AS SELECT rowid AS rid, cve, split, stage, url, {', '.join(cols)}, {HAS_AV_SQL} AS has_av FROM t")
    con.execute("ALTER TABLE f ADD COLUMN nw INTEGER; UPDATE f SET nw = " + " + ".join(f"w_{k}::INT" for k in WORDS))
    derived = {"vector_no_av": "vector_core AND NOT has_av", "metric_words_3": "nw >= 3", **({} if strong_only else {"metric_words_2": "nw >= 2"}),
               "vector_lowercase": f"rid IN (SELECT rowid FROM t WHERE regexp_matches(text, '{VLOW_RX}'))"}
    for k, e in derived.items():
        con.execute(f"ALTER TABLE f ADD COLUMN {k} BOOLEAN; UPDATE f SET {k} = {e}")
    print("regex classes", round(time.time() - t0, 1), "s", flush=True)
    cand = [] if strong_only else con.execute("SELECT rowid, text FROM t WHERE regexp_matches(text, '(?i)(cvss|score|severity|rating)[^0-9\\n]{0,30}[0-9]')").fetchall()
    sa = {rid for rid, tx in cand if score_hits(tx)}
    nv = {}
    with gzip.open(nvd, "rt") as fh:
        for l in fh:
            x = json.loads(l); v = [y["vector"] for y in x["nvd_v31"] if y.get("type") == "Primary"] or [y["vector"] for y in x["nvd_v31"]]
            if v:
                nv[x["cve"]] = v[0]
    rows = [(c, v[v.index("AC:"):].lower(), "%.1f" % base31(v)) for c, v in nv.items() if "AC:" in v]
    con.execute("CREATE TABLE nv (cve VARCHAR, body VARCHAR, score VARCHAR)"); con.executemany("INSERT INTO nv VALUES (?,?,?)", rows)
    nvv = {r for (r,) in con.execute("SELECT t.rowid FROM t JOIN nv USING (cve) WHERE strpos(lower(regexp_replace(text, '\\s+', '', 'g')), body) > 0").fetchall()}
    nsc_c = con.execute(f"""SELECT t.rowid, t.text, nv.score FROM t JOIN nv USING (cve)
                           WHERE regexp_matches(text, '{NVD_SCORE_CANDIDATE}' || replace(nv.score, '.', '\\.'))""").fetchall()
    nsc = set()
    for rid, tx, sc in nsc_c:
        for m in score_hits(tx):
            if m.group(3) in (sc, sc.rstrip("0").rstrip(".")) or ("%.1f" % float(m.group(3)) == sc and "." in m.group(3)):
                nsc.add(rid); break
    for k, s in ((() if strong_only else (("score_after_anchor", sa),)) + (("nvd_vector", nvv), ("nvd_score", nsc))):
        con.execute(f"ALTER TABLE f ADD COLUMN {k} BOOLEAN; UPDATE f SET {k} = rid IN (SELECT unnest(?::BIGINT[]))", [sorted(s)])
    print("python classes", round(time.time() - t0, 1), "s", flush=True)
    every = list(classes) + list(derived) + ([] if strong_only else ["score_after_anchor"]) + ["nvd_vector", "nvd_score"]
    res = {"view": view, "nvd": nvd, "strong_only": strong_only, "sections_scanned": n_sec, "packets_scanned": n_pk, "nvd_v31_cves": len(nv),
           "packets_by_split": dict(con.execute("SELECT split, count(DISTINCT cve) FROM t GROUP BY split").fetchall()), "classes": {}}
    with open(os.path.join(out, "samples_strong.jsonl" if strong_only else "samples.jsonl"), "w") as fo:
        for k in every:
            ns, npk = con.execute(f"SELECT count(*), count(DISTINCT cve) FROM f WHERE {k}").fetchone()
            bys = dict(con.execute(f"SELECT split, count(DISTINCT cve) FROM f WHERE {k} GROUP BY split ORDER BY split").fetchall())
            bst = dict(con.execute(f"SELECT stage, count(*) FROM f WHERE {k} GROUP BY stage ORDER BY 2 DESC LIMIT 8").fetchall())
            res["classes"][k] = {"sections": ns, "packets": npk, "packets_by_split": bys, "sections_by_stage_top8": bst}
            for cve, sp, st, url, ex in con.execute(f"""SELECT t.cve, t.split, t.stage, t.url, regexp_extract(t.text, '(?i).{{0,80}}(?:{q(sample_pattern(k))}).{{0,60}}')
                                                      FROM f JOIN t ON t.rowid = f.rid WHERE f.{k} ORDER BY hash(t.rowid) LIMIT 40""").fetchall():
                fo.write(json.dumps({"class": k, "cve": cve, "split": sp, "stage": st, "url": url, "excerpt": ex}, ensure_ascii=False) + "\n")
    res["seconds"] = round(time.time() - t0, 1)
    with open(os.path.join(out, "leak_scan_strong.json" if strong_only else "leak_scan.json"), "w") as fo:
        json.dump(res, fo, indent=1)
    print(json.dumps({k: (v["sections"], v["packets"], v["packets_by_split"]) for k, v in res["classes"].items()}, indent=0))


def sample_pattern(k):
    """the pattern a sample excerpt is cut around, per class"""
    return CLASSES.get(k) or (WORDS["av"] + "|" + WORDS["pr"] + "|" + WORDS["c"] if k.startswith("metric_words") else
                              CLASSES["vector_core"] if k in ("vector_no_av", "vector_lowercase", "nvd_vector") else
                              r"(?:cvss|score|severity|rating)[^0-9\n]{0,40}[0-9]")


if __name__ == "__main__":
    main(sys.argv[1:])
