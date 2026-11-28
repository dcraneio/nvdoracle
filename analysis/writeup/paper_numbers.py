"""Checks that every number quoted in docs/PAPER.md and in the README's "Results at a glance" section appears in the full report,
docs/WRITEUP.md, so the short documents cannot drift from the record. Section, figure and research-question references and small
integers (<= 12) heading lines and DOIs are skipped. Writes a JSON result and exits non-zero on any number the report does not contain.
Usage: python3 analysis/writeup/paper_numbers.py [OUT_JSON]   (run from the repo root; default results/writeup/paper_numbers.json)"""
import json, re, sys

NUM = re.compile(r"(?<![\w.])[-+]?\d[\d,]*(?:\.\d+)?%?")
REF = re.compile(r"(?:report|section|sections|Figure|RQ|Appendix|A\.|B\.|C\.|D\.|E\.)\s*$", re.I)


def norm(tok):
    return tok.strip("+-%").rstrip(".,")


def numbers(text):
    text = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
    text = re.sub(r"\b10\.\d{4,}/\S+", "", text)  # DOIs are identifiers, not measurements
    out = []
    for m in NUM.finditer(text):
        if REF.search(text[max(0, m.start() - 12):m.start()]):
            continue
        for part in re.split(r"(?<=\d)-(?=\d)", m.group(0)):
            n = norm(part)
            if not n or (n.isdigit() and int(n) <= 12):
                continue
            out.append(n)
    return out


def main(out_path):
    report = open("docs/WRITEUP.md", encoding="utf-8").read()
    have = {norm(t) for t in NUM.findall(report)} | {norm(p) for t in NUM.findall(report) for p in re.split(r"(?<=\d)-(?=\d)", t)}
    readme = open("README.md", encoding="utf-8").read()
    i = readme.index("## Results at a glance"); j = readme.index("\n## ", i + 5)
    result = {}
    for name, text in (("docs/PAPER.md", open("docs/PAPER.md", encoding="utf-8").read()), ("README.md#results-at-a-glance", readme[i:j])):
        nums = numbers(text)
        miss = sorted({n for n in nums if n not in have})
        result[name] = {"numbers_checked": len(nums), "not_in_report": miss}
    result["pass"] = all(not v["not_in_report"] for k, v in result.items() if k != "pass")
    json.dump(result, open(out_path, "w", encoding="utf-8"), indent=1)
    print(json.dumps(result, indent=1))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "results/writeup/paper_numbers.json"))
