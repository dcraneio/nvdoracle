"""Extra CVSS scrub patterns (2026-09-27, after 1,860 sections kept bare vectors) and the leak test used as a guard.
BARE_VECTOR: three or more CVSS metric pairs (v2/v3/v4 keys, KEY:VALUE separated by /), optional CVSS2# / CVSS:x.y/ / CVSS v3.1: prefix, optional parentheses.
INT_SCORE: 'CVSS' within 40 characters of a whole or decimal score; BASE_SCORE: 'base score' followed by a number."""
import re
KEYS = r"(?:AV|AC|AT|PR|Au|UI|S|C|I|A|VC|VI|VA|SC|SI|SA|E|RL|RC|CDP|TD|CR|IR|AR|MAV|MAC|MAT|MPR|MUI|MS|MC|MI|MA|MVC|MVI|MVA|MSC|MSI|MSA)"
BARE_VECTOR = re.compile(r"\(?\s*(?:CVSS(?:v?[234](?:\.[01])?)?\s*[#:/]?\s*)?/?" + KEYS + r"\s*:\s*[A-Z]{1,2}(?:\s*/\s*" + KEYS + r"\s*:\s*[A-Z]{1,2}){2,}\s*\)?")
INT_SCORE = re.compile(r"\bCVSS[^\n]{0,40}?\b(?:10(?:\.0)?|[0-9](?:\.[0-9])?)\b", re.I)
BASE_SCORE = re.compile(r"\bbase\s*score\s*[:=]?\s*(?:10(?:\.0)?|[0-9](?:\.[0-9])?)\b", re.I)
EXTRA_RULES = [BARE_VECTOR, INT_SCORE, BASE_SCORE]
LEAK = re.compile(r"(?:CVSS:[234]\.[0-9]/)?\bAV:[NALP]/AC:[LHM]/(?:PR|Au|AT):[A-Z]")
