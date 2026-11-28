#!/usr/bin/env python3
"""NVD conflict audit, final step: do the references settle which side of each split is right? 2026-10-10. CPU;
read-only on inputs.

Input: the per-unit file of analysis/nvd_conflict_audit.py (sha256 e139259a; unit = near-identical CVE pair x metric where NVD's values
differ) and a sections file. Each CVE's reference text (non-cvelist sections) is read into the set of values its wording supports for
the unit's metric (READERS below; mechanical regex readings):
  PR  unauthenticated / without authentication -> N; authenticated, logged-in, low role (subscriber, contributor, author, user) -> L;
      administrator / admin / high privileges -> H
  UI  'no user interaction', 'without (any) user interaction', 'does not require user interaction' -> N; victim, click, visit, trick,
      social engineering, crafted link/url/page, user must open -> R
  AV  local attacker/user, locally -> L; physical access -> P; adjacent, same network/subnet, bluetooth -> A; remote(ly), over the
      network/internet -> N
  AC  race condition, man-in-the-middle, non-default/specific configuration -> H
  S   sandbox escape, guest to host, escape the container/VM, cross-site scripting -> C
  C/I/A  impact wording for that metric or code execution -> 'impact' (stands for H or L, i.e. not N)
Per unit, with R = union of both CVEs' readings (near-identical descriptions; the same facts), and va, vb the NVD values:
  favors_one_side   R matches exactly one of va, vb (for C/I/A: one side is N and the other is not, and R says impact)
  own_refs_each     not favors_one_side, and each CVE's own reading matches its own NVD value but not the other's
  both_values       R matches both va and vb
  no_value          the references give no reading for this metric that matches either side (incl. H vs L impact splits)
Reported for all units, the audit's classes, and the 'undecidable' class by metric.
Usage: nvd_conflict_resolve.py OUT_JSON UNITS_JSONL_GZ SECTIONS
"""
import collections, gzip, hashlib, json, re, sys

OUT, UNITS, SEC = sys.argv[1:4]
M = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
R = lambda p: re.compile(p, re.I)
READERS = {
    "PR": [("N", R(r"\bunauthenticated\b|without (any )?authentication|no authentication|does not require authentication")),
           ("L", R(r"\bauthenticated (remote )?(user|attacker)|logged[- ]in|low[- ]privileg|\b(subscriber|contributor|author)[- ]level|with (valid )?credentials")),
           ("H", R(r"administrator|\badmin(istrative)? (privileges|access|rights|user|account)|high[- ]privileg|root (access|privileges)"))],
    "UI": [("N", R(r"no user interaction|without (any )?user interaction|does not require (any )?user interaction|zero[- ]click")),
           ("R", R(r"\bvictim\b|\bclick|\bvisit(s|ing)?\b|\btrick|social engineering|crafted (link|url|page|email)|user (must|to) open|convinc"))],
    "AV": [("L", R(r"\blocal (attacker|user)|\blocally\b|local access")), ("P", R(r"physical access|physically")),
           ("A", R(r"\badjacent\b|same (network|subnet|lan)|bluetooth")), ("N", R(r"\bremote(ly)?\b|over the (network|internet)|network[- ]accessible"))],
    "AC": [("H", R(r"race condition|man[- ]in[- ]the[- ]middle|non[- ]default|specific configuration"))],
    "S": [("C", R(r"sandbox escape|escape (the |from the )?(sandbox|container|vm|virtual machine|guest)|guest[- ](to[- ])?host|cross[- ]site scripting|\bxss\b"))],
    "C": [("impact", R(r"disclos|leak|expos|read arbitrary|sensitive (information|data)|obtain (sensitive|information|credentials)|execute arbitrary|code execution"))],
    "I": [("impact", R(r"modif|tamper|overwrite|write arbitrary|alter|spoof|forge|upload arbitrary|delete|execute arbitrary|code execution"))],
    "A": [("impact", R(r"denial[- ]of[- ]service|\bdos\b|crash|\bhang|exhaust|infinite loop|out[- ]of[- ]memory|reboot|execute arbitrary|code execution"))],
}


def match(m, readings, v):
    if m in ("C", "I", "A"): return "impact" in readings and v != "N"
    return v in readings


def main():
    units = [json.loads(l) for l in gzip.open(UNITS, "rt")]
    need = {u["a"] for u in units} | {u["b"] for u in units}
    rd = collections.defaultdict(lambda: collections.defaultdict(set))
    for l in gzip.open(SEC, "rt", encoding="utf-8"):
        r = json.loads(l); c = r["cve"]
        if c not in need or r["stage"] == "cvelist": continue
        for m, rs in READERS.items():
            for v, rx in rs:
                if v not in rd[c][m] and rx.search(r["text"]): rd[c][m].add(v)
    tab = collections.defaultdict(collections.Counter)
    for u in units:
        m, va, vb = u["metric"], u["va"], u["vb"]; ra, rb = rd[u["a"]][m], rd[u["b"]][m]; Ru = ra | rb
        ma, mb = match(m, Ru, va), match(m, Ru, vb)
        if ma != mb: out = "favors_one_side"
        elif match(m, ra, va) and not match(m, ra, vb) and match(m, rb, vb) and not match(m, rb, va): out = "own_refs_each"
        elif ma and mb: out = "both_values"
        else: out = "no_value"
        for k in ("all", u["class"], f"{u['class']}|{m}"): tab[k][out] += 1; tab[k]["units"] += 1
    fmt = lambda t: {"units": t["units"], **{k: {"n": t[k], "share": round(t[k] / t["units"], 4)} for k in ("favors_one_side", "own_refs_each", "both_values", "no_value")}}
    res = {"script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(), "inputs": [UNITS, SEC],
           "by_class": {k: fmt(v) for k, v in tab.items() if "|" not in k},
           "undecidable_by_metric": {m: fmt(tab[f"undecidable|{m}"]) for m in M if tab[f"undecidable|{m}"]["units"]}}
    json.dump(res, open(OUT, "w"), indent=1)
    for k, v in res["by_class"].items(): print(k, v["units"], {x: v[x]["share"] for x in ("favors_one_side", "own_refs_each", "both_values", "no_value")})
    for k, v in res["undecidable_by_metric"].items(): print("  undecidable", k, v["units"], {x: v[x]["share"] for x in ("favors_one_side", "own_refs_each", "both_values", "no_value")})


if __name__ == "__main__":
    main()
