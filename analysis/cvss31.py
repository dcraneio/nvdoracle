"""CVSS v3.1 base score from a vector string, per the FIRST CVSS v3.1 specification
(section 7.1 base equations, Appendix A Roundup). No external dependencies."""
import math

METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
     "UI": {"N": 0.85, "R": 0.62}, "CIA": {"H": 0.56, "L": 0.22, "N": 0.0}}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def parse(vec):
    parts = vec.split("/")
    if not parts[0].startswith("CVSS:3."):
        raise ValueError(vec)
    d = dict(p.split(":") for p in parts[1:])
    return {m: d[m] for m in METRICS}


def roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def base_score(vec):
    m = parse(vec)
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    if m["S"] == "U":
        imp = 6.42 * iss
    else:
        imp = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exp = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * PR[m["S"]][m["PR"]] * W["UI"][m["UI"]]
    if imp <= 0:
        return 0.0
    return roundup(min(imp + exp, 10)) if m["S"] == "U" else roundup(min(1.08 * (imp + exp), 10))


def severity(score):
    if score == 0:
        return "NONE"
    return "LOW" if score < 4 else "MEDIUM" if score < 7 else "HIGH" if score < 9 else "CRITICAL"


def canon(vec):
    m = parse(vec)
    return "/".join("%s:%s" % (k, m[k]) for k in METRICS)
