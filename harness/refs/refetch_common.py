"""Shared state and routing for the final refetch lanes (2026-10-09). Stdlib only.

Every work-list URL moves through lanes; its state is derived only from the lanes' own index files, so any lane can be stopped,
restarted or rerun without a separate state store:
  web       refetch_web.py            ROOT/web/index.jsonl
  browser   refetch_browser.py        ROOT/browser/round_*/shard_*/index.jsonl   (sandboxed Chromium, js_pull.py)
  wayback   refetch_wayback.py        ROOT/wayback/index.jsonl                  (playback, capture closest to CVE publication)
Routing (state of one URL):
  parse_only        lane msrc_parse (CVE already in a fetched MSRC CVRF month document): no fetch
  pending_web       no web record yet
  fetched_web       web ok and not weak, and not a JavaScript-rendered source
  pending_browser   web blocked (401/403/429), web ok but weak, or JavaScript-rendered source; no browser record yet
  fetched_browser   browser ok with >= BROWSER_MIN_CHARS visible text, not a root/parking-page redirect (2026-10-10)
  held_tls          web failed on TLS certificate verification (also eligible for Wayback, at lower priority)
  pending_wayback   any other failure (incl. browser failure); no Wayback record yet
  fetched_wayback   Wayback capture of the URL itself (not a capture that redirected elsewhere)
  fetched_render    full-render lane (refetch_render.py, 2026-10-10) got usable text, HTTP < 400
  pending_paced / fetched_paced   work-list lane "paced" (Patchstack, 2026-10-10): one plain request every 6 s (refetch_paced.py)
  fetched_svn       file/diff from plugins.svn.wordpress.org for a plugins.trac.wordpress.org reference (refetch_svn.py, 2026-10-10)
  fetched_swh       Software Heritage copy of a deleted GitHub file (refetch_swh.py, 2026-10-10)
  exhausted         every lane tried, nothing usable
Work-list lanes (first lane to try): web (default), msrc_parse (no fetch), and since 2026-10-09:
  browser_first     the URL was fetched before but the stored page is an empty document or a JavaScript/sign-in shell: skip the plain
                    fetch, render in the browser lane, then Wayback if rendering gives no usable text
  wayback_only      the stored page is a bot-check interstitial (no challenge solving): straight to Wayback
"""
import glob, json, os
from analysis.paths import DATA  # NVDORACLE_DATA, else <repo>/data

ROOT = os.environ.get("RF_ROOT") or DATA + "/refs/20261009-refetch"
BROWSER_MIN_CHARS = 300
FETCHED = ("fetched_web", "fetched_browser", "fetched_wayback", "fetched_render", "fetched_swh", "fetched_paced", "fetched_svn")


def read_index(path):
    out = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for l in f:
                try:
                    r = json.loads(l)
                except ValueError:
                    continue
                out[r["url"]] = r
    return out


def load_worklist(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f]


def load_state(root=None):
    """(web, browser, wayback) lane records of the store at root (default ROOT)"""
    root = root or ROOT
    web = read_index(os.path.join(root, "web", "index.jsonl"))
    browser = {}
    for p in sorted(glob.glob(os.path.join(root, "browser", "round_*", "shard_*", "index.jsonl"))):
        browser.update(read_index(p))
    wayback = read_index(os.path.join(root, "wayback", "index.jsonl"))
    return web, browser, wayback


def load_extra(root=None):
    """Render lane (ROOT/render/[pass_*/]shard_*/index.jsonl) and Software Heritage lane (ROOT/swh/index.jsonl) records."""
    root = root or ROOT
    render = {}
    for p in sorted(glob.glob(os.path.join(root, "render", "shard_*", "index.jsonl")) +
                    glob.glob(os.path.join(root, "render", "pass_*", "shard_*", "index.jsonl"))):
        render.update(read_index(p))
    return render, read_index(os.path.join(root, "swh", "index.jsonl"))


LANDING_PATHS = {"", "/lander", "/index.html", "/home", "/en", "/en-us"}


def landing_redirect(url, final):
    """True when a request for a deeper path ended on a site root or a parking/landing page (2026-10-10: parked domains such as
    securitytracker.com -> /lander, dead sites redirecting to their home page). Such pages are not the referenced document."""
    from urllib.parse import urlsplit
    if not final:
        return False
    a, b = urlsplit(url), urlsplit(final)
    return a.path.rstrip("/") != "" and b.path.rstrip("/") in LANDING_PATHS


def browser_ok(b):
    return (b is not None and b.get("status") == "ok" and (b.get("chars") or 0) >= BROWSER_MIN_CHARS
            and not landing_redirect(b.get("url", ""), b.get("final_url")))


def load_svn(root=None):
    """WordPress plugin SVN lane for plugins.trac.wordpress.org references (refetch_svn.py, 2026-10-10): ROOT/svn/index.jsonl."""
    return read_index(os.path.join(root or ROOT, "svn", "index.jsonl"))


def load_paced(root=None):
    """Paced single-host lane (refetch_paced.py, 2026-10-10): ROOT/paced/index.jsonl."""
    return read_index(os.path.join(root or ROOT, "paced", "index.jsonl"))


def render_ok(r):
    return (r is not None and r.get("status") == "ok" and (r.get("http_status") or 0) < 400
            and not landing_redirect(r.get("url", ""), r.get("final_url")))


def needs_browser(w, rec):
    if rec["cls"] == "not_fetched_js":
        return True
    if w["status"] == "ok":
        return bool(w.get("weak"))
    return w.get("http") in (401, 403, 429)


def route(rec, web, browser, wayback, render=None, swh=None, paced=None, svn=None):
    u = rec["url"]
    if rec["lane"] == "msrc_parse":
        return "parse_only"
    if svn is not None and (svn.get(u) or {}).get("status") == "ok":
        return "fetched_svn"
    if rec["lane"] == "paced":
        pr = (paced or {}).get(u)
        if pr is not None and pr.get("status") == "ok":
            return "fetched_paced"
        b_ = browser.get(u)
        if browser_ok(b_):
            return "fetched_browser"  # fetched by the browser lane before the URL moved to the paced lane
        if pr is None or pr.get("status") == "blocked":
            return "pending_paced"
        wb_ = wayback.get(u)
        if wb_ is not None and wb_.get("status") == "ok" and not wb_.get("redirected_elsewhere"):
            return "fetched_wayback"
        return "exhausted" if wb_ is not None else "pending_wayback"
    if render is not None and render_ok(render.get(u)):
        return "fetched_render"
    if swh is not None and (swh.get(u) or {}).get("status") == "ok":
        return "fetched_swh"
    wb = wayback.get(u)
    if wb is not None and wb.get("status") == "ok" and not wb.get("redirected_elsewhere"):
        return "fetched_wayback"
    if rec["lane"] == "wayback_only":
        return "exhausted" if wb is not None else "pending_wayback"
    if rec["lane"] == "browser_first":
        b = browser.get(u)
        if b is None:
            return "pending_browser"
        if browser_ok(b):
            return "fetched_browser"
        return "exhausted" if wb is not None else "pending_wayback"
    w = web.get(u)
    if w is None:
        return "pending_web"
    if needs_browser(w, rec):
        b = browser.get(u)
        if b is None:
            return "pending_browser"
        if browser_ok(b):
            return "fetched_browser"
    elif w["status"] == "ok":
        return "fetched_web"
    if wb is not None:
        return "exhausted"
    if w["status"] == "failed" and (w.get("err") or "").startswith("tls_cert"):
        return "held_tls"
    return "pending_wayback"
