"""Stage A (v2: all fetch stores, incremental): parse every cached reference document once into text blocks (reused by every later run).
Input: $NVDORACLE_DATA/refs/20260926/{kernel,ghsa,ghsa_repo,github_api,web}/index.jsonl + content.
Output: $NVDORACLE_DATA/derived/refs-parsed-20260927.jsonl.gz, one line per document:
  {stage, url, host, cves:[all CVE ids the NVD reference lists attach to this URL], blocks:[text blocks in page order]}
HTML: selectolax; script/style/noscript/svg/nav/header/footer/aside/form/button/iframe/template and role=navigation|banner|contentinfo removed;
block-level tags become block boundaries. JSON sources: summary/title/details/description/message/body fields, split on blank lines.
Parallel over documents (workers ignore SIGINT; parent terminates the pool on Ctrl+C; pool torn down in finally).
Unchanged since 2026-09-27: html_blocks,
split and json_blocks are the splitters harness/refs/closeout_parse.py uses (import harness.refs.refs_parse)."""
import gzip, html as H, json, multiprocessing as mp, os, re, signal, sys, time
from selectolax.parser import HTMLParser
from analysis.paths import DATA  # NVDORACLE_DATA, else <repo>/data
OUT = DATA + "/derived/refs-parsed-20260927.jsonl.gz"
# v2: every fetch store; documents already in OUT (by url) are not parsed again, so reruns only parse what newly arrived.
STORES = [(DATA + "/refs/20260926", ("kernel", "ghsa", "ghsa_repo", "github_api", "web")),
          (DATA + "/refs/20260927", ("ghsa", "ghsa_repo", "github_api", "web", "ghweb")),
          (DATA + "/refs/20260927-ghweb-trial", ("",)),
          (DATA + "/refs/20260927b", ("web", "kernel", "ghsa", "gh_commit", "gh_issue", "ghweb", "gh_adv_web", "trac_svn",
                                              "bz_redhat", "bz_mozilla", "gitlab_api", "apache_api", "chromium_json", "hackerone_json", "gh_meta")),
          (DATA + "/refs/20260927b-retry", ("web",)),
          (DATA + "/refs/20260927b-extra", ("web",)),
          (DATA + "/refs/20260927b-js", ("js_browser_0", "js_browser_1", "js_browser_2", "js_browser_3", "js_browser_4", "js_browser_5", "js_browser_6", "js_browser_7",)),
          (DATA + "/refs/20260927d-retry", ("web",)),
          (DATA + "/refs/20260927d-wayback", ("wayback",)),
          (DATA + "/refs/20260927d-js", ("js_browser_0", "js_browser_1", "js_browser_2", "js_browser_3", "js_browser_4", "js_browser_5", "js_browser_6", "js_browser_7",))]  # browser pulls (sandboxed containers) + stage D salvage  # plan B + web retry
DROP = ["script", "style", "noscript", "svg", "nav", "header", "footer", "aside", "form", "button", "iframe", "template", "select"]
BLOCK = re.compile(r"</?(?:p|div|li|tr|th|td|h[1-6]|br|pre|table|thead|tbody|section|article|dd|dt|dl|blockquote|ul|ol|hr|main|figure|caption)\b[^>]*>", re.I)
WS = re.compile(r"[ \t\r\f\v ]+")
def html_blocks(raw):
    t = HTMLParser(raw)
    for tag in DROP:
        for n in t.css(tag): n.decompose()
    for n in t.css('[role="navigation"],[role="banner"],[role="contentinfo"]'): n.decompose()
    root = t.body or t.root
    if root is None: return []
    marked = BLOCK.sub("\n\n", root.html or "")
    text = HTMLParser(marked).text(separator=" ")
    return split(text)
def split(text):
    out = []
    for b in re.split(r"\n\s*\n", H.unescape(text)):
        b = WS.sub(" ", b).replace("\n", " ").strip()
        if b: out.append(b)
    return out
FIELDS = ("summary", "title", "details", "description", "message", "body")
def json_blocks(raw):
    try: j = json.loads(raw)
    except Exception: return split(raw)
    parts = []
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in FIELDS and isinstance(v, str): parts.append(v)
                elif k not in ("severity", "cvss", "cvss_severities", "database_specific", "patch", "files", "author", "committer", "user", "reactions"): walk(v)
        elif isinstance(o, list):
            for v in o: walk(v)
    walk(j); return split("\n\n".join(parts))
def work(task):
    stage, url, path, cves = task
    try: raw = gzip.open(path, "rt", errors="replace").read()
    except Exception as e: return {"stage": stage, "url": url, "error": type(e).__name__}
    try:
        if stage in ("ghsa", "ghsa_repo", "github_api", "gh_issue", "bz_redhat", "bz_mozilla", "apache_api", "chromium_json", "hackerone_json"): blocks = json_blocks(raw)
        elif stage == "gitlab_api": blocks = json_blocks(raw) if raw.lstrip().startswith("{") else (html_blocks(raw) if "<" in raw[:4000] else split(raw))
        elif stage in ("kernel", "gh_commit", "trac_svn"): blocks = split(raw)
        else: blocks = html_blocks(raw) if "<" in raw[:4000] else split(raw)
    except Exception as e: return {"stage": stage, "url": url, "error": type(e).__name__}
    host = re.sub(r"^https?://([^/:]+).*", r"\1", url).lower()
    return {"stage": stage, "url": url, "host": host, "cves": cves, "blocks": blocks}
def init(): signal.signal(signal.SIGINT, signal.SIG_IGN)
def main():
    t0 = time.time(); tasks = []; have = set(); prior = 0
    # v3: only the leading stage/url fields of existing rows are read (no block parsing); rows that failed to parse are not retried
    # unless PARSE_RETRY_ERRORS=1 (their failures are deterministic, and appending would otherwise duplicate them every run)
    HEAD = re.compile(r'^\{"stage": "[^"]*", "url": "((?:[^"\\]|\\.)*)", "(error|host)"')
    retry = os.environ.get("PARSE_RETRY_ERRORS") == "1"
    if os.path.exists(OUT):
        for l in gzip.open(OUT, "rt"):
            prior += 1; m = HEAD.match(l)
            if m: u, kind = json.loads('"' + m.group(1) + '"'), m.group(2)
            else:
                r = json.loads(l); u, kind = r["url"], ("error" if "error" in r else "host")
            if kind == "host" or not retry: have.add(u)
    for store, stages in STORES:
        for stage in stages:
            idx = os.path.join(store, stage, "index.jsonl")
            if not os.path.exists(idx): continue
            for l in open(idx):
                x = json.loads(l)
                if x.get("status") not in ("ok", 200) or not x.get("file") or x["url"] in have: continue
                st = stage or "ghweb"; have.add(x["url"])
                tasks.append((st, x["url"], os.path.join(store, stage, x["file"]), sorted(set(x["cves"]))))
    if len(sys.argv) > 1: tasks = tasks[: int(sys.argv[1])]
    print("previously parsed", prior, "new documents", len(tasks), flush=True)
    pool = mp.Pool(max(1, os.cpu_count() - 2), initializer=init); n = err = 0; tmp = OUT + ".new.gz"
    try:
        if tasks:
            with gzip.open(tmp, "wt", compresslevel=3) as o:  # new rows as one complete gzip member ...
                for r in pool.imap_unordered(work, tasks, chunksize=64):
                    n += 1; err += "error" in r; o.write(json.dumps(r) + "\n")
                    if n % 10000 == 0: print("parsed", n, "errors", err, round(time.time() - t0), "s", flush=True)
            with open(OUT, "ab") as f, open(tmp, "rb") as g:  # ... appended to the existing file (gzip readers read concatenated members)
                while True:
                    chunk = g.read(1 << 24)
                    if not chunk: break
                    f.write(chunk)
            os.remove(tmp)
    except KeyboardInterrupt:
        pool.terminate(); print("interrupted", flush=True); sys.exit(130)
    finally:
        pool.close(); pool.join()
    print("done", n, "errors", err, round(time.time() - t0), "s", flush=True)
if __name__ == "__main__": main()
