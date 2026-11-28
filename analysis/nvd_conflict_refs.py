#!/usr/bin/env python3
"""NVD conflict audit, references step: of the metric conflicts the descriptions cannot decide, how many have reference text that
addresses the metric? 2026-10-10. CPU; read-only on inputs.

Input: the per-unit file of analysis/nvd_conflict_audit.py (sha256 e139259a; unit = near-identical CVE pair x metric where NVD's
values differ). For every unit, the reference sections (non-cvelist stages) of both CVEs from the given sections file are searched with
the SAME cue patterns as the audit (copied verbatim below). A unit is 'addressed in references' when either CVE's reference text
contains wording bearing on the metric. Reported for the audit's 'undecidable' class (the question) and, for context, all classes;
by metric; and how many units have reference text at all (either CVE / both CVEs).
Usage: nvd_conflict_refs.py OUT_JSON UNITS_JSONL_GZ SECTIONS
"""
import collections, gzip, hashlib, json, re, sys

OUT, UNITS, SEC = sys.argv[1:4]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
CUES = {
    "AV": r"\blocal(ly)?\b|physical|adjacent|same network|network|remote(ly)?|over the internet|bluetooth|usb",
    "AC": r"race condition|man[- ]in[- ]the[- ]middle|non[- ]default|specific configuration|timing|brute[- ]?force|predict",
    "PR": r"unauthenticated|without authentication|authenticated|logged[- ]in|privileg|administrator|\badmin\b|credentials|any user",
    "UI": r"user interaction|victim|trick(ing)?|convinc|social engineering|click|visit|open(s|ing)? a|crafted (link|url|page)|cross[- ]site",
    "S": r"sandbox|escape|guest|hypervisor|host os|container|cross[- ]site|other (components|systems)|browser",
    "C": r"disclos|leak|expos|read arbitrary|sensitive|obtain|information|confidential|execute arbitrary|code execution",
    "I": r"modif|tamper|overwrite|write arbitrary|inject|alter|spoof|forge|upload|delete|execute arbitrary|code execution",
    "A": r"denial[- ]of[- ]service|\bdos\b|crash|hang|exhaust|infinite loop|out[- ]of[- ]memory|reboot|unavailab|execute arbitrary|code execution",
}
CX = {m: re.compile(p, re.I) for m, p in CUES.items()}


def main():
    units = [json.loads(l) for l in gzip.open(UNITS, "rt")]
    need = {u["a"] for u in units} | {u["b"] for u in units}
    hit = collections.defaultdict(set); has = set()
    for l in gzip.open(SEC, "rt", encoding="utf-8"):
        r = json.loads(l); c = r["cve"]
        if c not in need or r["stage"] == "cvelist": continue
        has.add(c); t = r["text"]
        for m in M:
            if m not in hit[c] and CX[m].search(t): hit[c].add(m)
    tab = collections.defaultdict(collections.Counter)
    for u in units:
        m = u["metric"]; ref_any = u["a"] in has or u["b"] in has; ref_both = u["a"] in has and u["b"] in has
        addr = m in hit[u["a"]] or m in hit[u["b"]]
        for k in (u["class"], "all", f"{u['class']}|{m}"):
            t = tab[k]; t["units"] += 1; t["refs_either"] += ref_any; t["refs_both"] += ref_both; t["addressed_in_refs"] += addr
    fmt = lambda t: {"units": t["units"], "with_refs_either_cve": t["refs_either"], "with_refs_both": t["refs_both"],
                     "addressed_in_refs": t["addressed_in_refs"], "addressed_share": round(t["addressed_in_refs"] / t["units"], 4) if t["units"] else None}
    res = {"script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(), "inputs": [UNITS, SEC],
           "by_class": {k: fmt(v) for k, v in tab.items() if "|" not in k},
           "undecidable_by_metric": {m: fmt(tab[f"undecidable|{m}"]) for m in M if tab[f"undecidable|{m}"]["units"]}}
    json.dump(res, open(OUT, "w"), indent=1); print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
