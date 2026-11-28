# NVDOracle reference corpus (gold sections, 2026-10-14)

Per-CVE text sections taken from the references of CVEs that NVD scored with CVSS v3.1, as used to train and score the NVDOracle
encoder. Each row is one section: the part of one reference document that belongs to one CVE, after cleaning. The sections come
from fetches made between 2026-09-26 and 2026-10-13 (UTC) and from bulk downloads of 2026-09-27.

Text is published only where the source's license allows redistribution. Every other row is published as a pointer: where the
text came from, when it was fetched, an archive link, and a hash of the text.

## Files

| File | Rows | Contents |
|---|---|---|
| `text.parquet` | 522,922 | sections with text, from licensed sources (275,057 CVEs) |
| `pointers.parquet` | 556,150 | sections without text (306,517 CVEs) |
| `manifest.json` | | counts by source and class, input and output hashes, build time |
| `LICENSES/` | | license texts for the text rows |

The gold sections file had 1,079,072 rows: 522,922 text + 556,150 pointers. Together the two files are the whole file: with
the text rows and the pointer rows merged by `row`, NVDOracle's ranker and scoring rebuild the facts they read from the sections
(products, section counts, kernel and Wordfence texts) exactly.

`text.parquet`: `row` (line number in the gold sections file, from 0), `cve`, `source`, `url`, `fetched_utc`, `license`,
`attribution`, `notice` (per-record copyright block, where the source has one), `text`, `chars`, `sha256` (of `text`, UTF-8).

`pointers.parquet`: `row`, `cve`, `source`, `host`, `url`, `fetched_utc` (blank for 699 rows with no fetch record),
`archive_url` (the Internet Archive snapshot used, for archive sources; otherwise a Wayback lookup at the fetch time), `chars`,
`sha256` (of the section text, so a holder of the same text can check it).

## Sources published as text

| Source | Rows | License | Attribution |
|---|---|---|---|
| CVE List records (`cvelist`) | 245,548 | CVE Program Terms of Use | The MITRE Corporation; `LICENSES/CVE-ToU.txt` |
| Linux kernel stable commits (`kernel`) | 87,358 | GPL-2.0 | git.kernel.org; `LICENSES/GPL-2.0.txt` |
| Red Hat CSAF/VEX (`redhat_vex`) | 68,606 | CC BY 4.0 | Red Hat, Inc.; `LICENSES/CC-BY-4.0.txt` |
| SUSE CSAF (`suse_csaf`) | 46,758 | CC BY 4.0 | SUSE LLC |
| Wordfence Intelligence (`wordfence`) | 37,911 | Wordfence Intelligence license | Defiant Inc.; per-record notice in `notice`; `LICENSES/Wordfence-Intelligence-Terms.txt` |
| WordPress plugin repository (`trac_svn`, `closeout_svn`) | 23,653 | GPL or GPL-compatible, per plugin | plugins.trac.wordpress.org |
| GitHub Advisory Database (`ghsa`) | 13,088 | CC BY 4.0 | GitHub, Inc. |

Reuse of a text row keeps its `attribution`, its `notice` where present, a link to its `url`, and the license it names.

## Sources published as pointers

General web pages (including archived copies and browser-rendered pages), GitHub pages and API content other than the Advisory
Database (including repository security advisories), Patchstack, the Microsoft Security Update Guide, mailing-list archives, bug
trackers and HackerOne reports. No open license for redistribution was found for these, and the bug trackers and reports carry
personal data. Per-source counts are in `manifest.json`.

Exploit-DB (`exploitdb_repo`, 30,444 rows) is also published as pointers only. Its rows came from a clone of the Exploit-DB
repository (commit 12879ca7, cloned 2026-10-11), which is distributed under GPL-2.0 and can be obtained from Exploit-DB directly.

## Notes

- Kernel commit text includes author names and email addresses, as published in the kernel's git history.
- The sections are cleaned extracts, not whole pages, so a page fetched again today will not match a pointer's hash; the hash
  identifies the text as it was used.
- This card describes licensing as stated by each source at the time of the build; it is not legal advice.
