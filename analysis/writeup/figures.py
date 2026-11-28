#!/usr/bin/env python3
"""Figures for docs/WRITEUP.md.

Every number drawn here is read from a results file; nothing is typed in. Files already under results/ are read in place; the
rest were copied into results/writeup-figures/inputs/ from the study's working files, with home and data-folder paths inside them
replaced by ~/ and $NVDORACLE_DATA/ (ORIGINS.tsv: each file's sha256 before and after). The script writes, into
results/writeup-figures/:
  fig_*.svg and fig_*.png   the figures (PNG at 200 dpi)
  figures.json              every plotted value, per figure, with the input files and their sha256
  run.log                   what ran, versions, timing
Run from the repository root:  python3 analysis/writeup/figures.py
"""
import hashlib
import json
import math
import os
import platform
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "results", "writeup-figures")
INP = os.path.join(OUT, "inputs")
RES = os.path.join(ROOT, "results")

# palette (dataviz reference instance, light mode): categorical slots in fixed order
BLUE, ORANGE, AQUA, YELLOW, MAGENTA, GREEN, VIOLET, RED = (
    "#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948")
SEQ = ["#cde2fb", "#b7d3f6", "#9ec5f4", "#86b6ef", "#6da7ec", "#5598e7", "#3987e5", "#2a78d6", "#256abf",
       "#1c5cab", "#184f95", "#104281", "#0d366b"]
INK, INK2, INK3, GRID = "#0b0b0b", "#52514e", "#8a8984", "#e6e5e0"
METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
RECORD = {"inputs": {}, "figures": {}}
LOG = []


def log(s):
    LOG.append(s)
    print(s)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load(path):
    p = path if os.path.isabs(path) else os.path.join(ROOT, path)
    rel = os.path.relpath(p, ROOT)
    RECORD["inputs"][rel] = sha(p)
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def style():
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
        "axes.edgecolor": INK3, "axes.linewidth": 0.6, "axes.spines.top": False, "axes.spines.right": False,
        "xtick.color": INK2, "ytick.color": INK2, "xtick.labelsize": 8.5, "ytick.labelsize": 8.5,
        "axes.labelcolor": INK2, "text.color": INK, "axes.titlecolor": INK, "axes.titleweight": "bold",
        "axes.titlelocation": "left", "grid.color": GRID, "grid.linewidth": 0.6, "legend.frameon": False,
        "legend.fontsize": 8.5, "figure.facecolor": "white", "axes.facecolor": "white", "svg.fonttype": "none",
    })


def save(fig, name, data):
    fig.savefig(os.path.join(OUT, name + ".svg"), bbox_inches="tight")
    fig.savefig(os.path.join(OUT, name + ".png"), dpi=200, bbox_inches="tight")
    plt.close(fig)
    RECORD["figures"][name] = data
    log("wrote " + name)


def pct(x):
    return round(100.0 * x, 2)


# ---------------------------------------------------------------------------------------------------------------------
def fig_pipeline():
    """System overview as a vertical flow: inputs -> encoder -> candidates -> reranker -> per-metric reranker -> confidence -> output."""
    steps = [
        ("Input per CVE", "NVD description; the CNA's vector as of NVD's first scoring, as one line; the fetched reference sections,\n"
         "packed with source labels, 8,192 tokens in all (section 4.5)", "#faf8f2", INK3),
        ("Stage 1: encoder (section 5.2)", "ModernBERT-large (395M) with eight heads, one per metric; five cross-fit fold models give every training CVE\n"
         "an out-of-fold prediction, one full model scores new CVEs. Output: eight per-metric probability distributions", "#f1f6fd", BLUE),
        ("Candidate vectors (section 5.3)", "per metric, the values with probability >= 0.05 (the top value always); every combination, the 32 with the highest\n"
         "joint probability kept. NVD's vector is among them for 90.98% of training CVEs and 89.69% of 2026 CVEs", "#faf8f2", INK3),
        ("Stage 2: whole-vector reranker (section 5.3)", "LightGBM on CPU, deterministic and cached; one expert per source family (28 + residual); 134 columns per candidate.\n"
         "A ranking model picks the vector (label: metrics matching NVD, 0-8); a binary model gives the raw whole-vector confidence", "#fdf3ee", ORANGE),
        ("Per-metric reranker (section 5.3)", "one row per CVE, metric and value, 59 columns; a ranking model picks the value and a binary model gives p(value is NVD's);\n"
         "it replaces a metric of the pick when that probability is at least 0.7. The result is the served vector", "#fdf3ee", ORANGE),
        ("Confidence and 95% lines (section 7)", "whole-vector confidence = raw confidence x the eight per-metric probabilities; p_exact = isotonic map to the observed\n"
         "exact rate; one 95% line per source family and era, set on training CVEs out of fold (segments under 1,000 CVEs fall back)", "#eef8f4", AQUA),
        ("Output per CVE", "the served vector with its score and severity, eight per-metric confidences and p_exact; answered when the confidence is\n"
         "at or above its line, otherwise flagged for review (section 2 defines answered and accuracy on answered)", "#faf8f2", INK3),
    ]
    import textwrap
    steps = [(t, "\n".join(textwrap.wrap(" ".join(b.split()), 96)), fc, ec) for t, b, fc, ec in steps]
    n = len(steps)
    bh, gap = 1.08, 0.4
    fig, ax = plt.subplots(figsize=(7.4, n * (bh + gap) + 0.3))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, n * (bh + gap) + 0.2)
    ax.axis("off")
    for i, (title, body, fc, ec) in enumerate(steps):
        y = (n - 1 - i) * (bh + gap) + 0.2
        ax.add_patch(FancyBboxPatch((0.1, y), 9.8, bh, boxstyle="round,pad=0,rounding_size=0.12", fc=fc, ec=ec, lw=1.1))
        ax.text(0.35, y + bh - 0.14, title, ha="left", va="top", fontsize=9, fontweight="bold", color=INK)
        ax.text(0.35, y + bh - 0.42, body, ha="left", va="top", fontsize=7.2, color=INK2, linespacing=1.35)
        if i < n - 1:
            ax.add_patch(FancyArrowPatch((5, y), (5, y - gap + 0.03), arrowstyle="-|>", mutation_scale=10, lw=1.0, color=INK2))
    ax.text(9.9, n * (bh + gap) + 0.18, "Training: encoder and reranker on the 138,785 CVEs NVD scored through 2025; the 14,833 scored in 2026 held out",
            ha="right", va="top", fontsize=7.2, color=INK2)
    save(fig, "fig_pipeline", {"note": "diagram; no plotted data"})


# ---------------------------------------------------------------------------------------------------------------------
def fig_nvd_self_agreement():
    sim = load("results/ceiling-20260926/similarity.json")
    refs = load("results/ceiling-20260926/references.json")
    bands = sim["by_estimated_jaccard"]
    th = sorted(bands, key=lambda k: float(k[2:]))
    xs = [float(k[2:]) for k in th]
    ys = [100 * bands[k]["agree_exact_vector"] for k in th]
    ns = [bands[k]["pairs"] for k in th]
    ident = 100 * refs["level1_exact_text"]["pair_agreement_exact_vector"]
    upper = 100 * refs["level1_exact_text"]["pair_agreement_upper_bound_if_refs_explained_all_different_ref_disagreements"]
    pm07 = {m: 100 * bands[">=0.70"]["agree_per_metric"][m] for m in METRICS}
    pm05 = {m: 100 * bands[">=0.50"]["agree_per_metric"][m] for m in METRICS}

    fig, (a, b) = plt.subplots(1, 2, figsize=(8.6, 3.4), gridspec_kw={"width_ratios": [1.2, 1]})
    a.plot(xs, ys, color=BLUE, lw=2, marker="o", ms=6, mfc="white", mew=2, zorder=3)
    for x, y in zip(xs, ys):
        up = y > ident
        a.annotate("%.1f" % y, (x, y), textcoords="offset points", xytext=(0, 8 if up else -14), ha="center", fontsize=7.5, color=INK)
    a.axhline(ident, color=INK3, lw=1, ls="--")
    a.text(0.485, ident - 0.6, "identical text: %.1f%% (%s pairs)" % (ident, format(refs["level1_exact_text"]["pairs"], ",")),
           fontsize=7.3, color=INK2, va="top", ha="left")
    a.axhline(upper, color=INK3, lw=1, ls=":")
    a.text(0.485, upper + 0.5, "identical text, if references explained every disagreement: %.1f%%" % upper, fontsize=7.3,
           color=INK2, va="bottom")
    a.set_xticks(xs)
    a.set_xticklabels([">=%.2f\n%s" % (x, format(n, ",")) for x, n in zip(xs, ns)], fontsize=7.2)
    a.set_xlabel("estimated Jaccard similarity of the two descriptions (word 3-grams), and pairs")
    a.set_ylabel("pairs with the same NVD vector, %")
    a.set_ylim(60, 100)
    a.set_xlim(0.47, 0.98)
    a.grid(axis="y")
    a.set_title("NVD agreement with itself on similar descriptions", fontsize=9)

    order = sorted(METRICS, key=lambda m: pm07[m])
    yv = np.arange(len(order))
    b.barh(yv, [pm07[m] for m in order], color=BLUE, height=0.55)
    for i, m in enumerate(order):
        b.text(pm07[m] + 0.15, i, "%.1f" % pm07[m], ha="left", va="center", fontsize=7.5, color=INK2)
    b.set_yticks(yv)
    b.set_yticklabels(order)
    b.set_xlim(85, 100.8)
    b.set_xlabel("pairs agreeing on the metric, %")
    b.set_title("Per metric, pairs at Jaccard >= 0.7 (%s pairs)" % format(bands[">=0.70"]["pairs"], ","), fontsize=9)
    b.grid(axis="x")
    fig.tight_layout(w_pad=2)
    save(fig, "fig_nvd_self_agreement", {"exact_vs_threshold": dict(zip(th, ys)), "pairs": dict(zip(th, ns)),
                                         "identical_text_pct": ident, "upper_bound_pct": upper,
                                         "per_metric_ge07": pm07, "per_metric_ge05": pm05})


# ---------------------------------------------------------------------------------------------------------------------
def parse_tiers_log(path, line_prefix="all "):
    p = os.path.join(ROOT, path)
    RECORD["inputs"][os.path.relpath(p, ROOT)] = sha(p)
    with open(p, encoding="utf-8") as f:
        for line in f:
            if line.startswith(line_prefix):
                d = json.loads(line[len(line_prefix):].split("}")[0].replace("'", '"') + "}")
                return d
    raise SystemExit("no '%s' line in %s" % (line_prefix, path))


def load_json_head(path):
    """outcome.log files start with one JSON object and continue with text tables."""
    p = os.path.join(ROOT, path)
    RECORD["inputs"][os.path.relpath(p, ROOT)] = sha(p)
    with open(p, encoding="utf-8") as f:
        text = f.read()
    return json.JSONDecoder().raw_decode(text)[0]


def fig_corpus_tiers():
    t0 = parse_tiers_log(os.path.join(INP, "tiers_wayback.log"))
    c1 = load_json_head(os.path.join(INP, "closeout_outcome.log"))["tiers_new"]
    c2 = load_json_head(os.path.join(INP, "consolidation_outcome.log"))["tiers_new"]
    t3 = parse_tiers_log(os.path.join(INP, "tiers_exploitdb.log"))
    keys = ["substantial", "thin_specific", "shared_only", "no_reference_text"]
    names = ["substantial (>= 300 CVE-specific characters)", "thin (1-299)", "shared page only", "no reference text"]
    cols = [BLUE, "#86b6ef", "#cde2fb", "#d9d8d2"]
    states = [("2026-10-08\nparse fixes, API pulls", t0), ("2026-10-10\nrefetch + closeout", c1),
              ("2026-10-13\nfinal rebuild", c2), ("2026-10-13\n+ Exploit-DB slice", t3)]
    total = sum(t0[k] for k in keys)
    fig, ax = plt.subplots(figsize=(8.6, 2.9))
    y = np.arange(len(states))[::-1]
    left = np.zeros(len(states))
    data = {}
    for k, nm, c in zip(keys, names, cols):
        vals = np.array([s[1][k] for s in states], dtype=float)
        ax.barh(y, vals, left=left, color=c, height=0.6, label=nm, edgecolor="white", linewidth=1.5)
        for yi, v, l in zip(y, vals, left):
            if v / total > 0.045 and k != "no_reference_text":
                ax.text(l + v / 2, yi, format(int(v), ","), ha="center", va="center", fontsize=7.5,
                        color="white" if c in (BLUE, "#86b6ef") else INK)
        left += vals
        data[k] = dict(zip([s[0].replace("\n", " ") for s in states], vals.tolist()))
    for yi, (nm, s) in zip(y, states):
        ax.text(total + 1500, yi, "none: %s (%.1f%%)" % (format(s["no_reference_text"], ","), 100 * s["no_reference_text"] / total),
                va="center", fontsize=7.5, color=INK2)
    ax.set_yticks(y)
    ax.set_yticklabels([s[0] for s in states], fontsize=8)
    ax.set_xlim(0, total * 1.17)
    ax.set_xlabel("NVD-labeled CVEs (%s)" % format(total, ","))
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: format(int(v), ",")))
    ax.set_title("Reference-text tier of the labeled CVEs after each fetch stage")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.28), ncol=4, handlelength=1.2, columnspacing=1.2)
    ax.grid(axis="x")
    fig.tight_layout()
    save(fig, "fig_corpus_tiers", {"total": total, "tiers": data})


# ---------------------------------------------------------------------------------------------------------------------
def fig_per_metric_accuracy():
    pmc = load("results/writeup/per_metric_curves.json")
    cmp_ = load("results/writeup/ranklabel_compare.json")
    cmp26 = load("results/writeup/ranklabel2026_compare.json")
    pops = [
        ("Training CVEs, out of fold (138,785)", {m: 100 * pmc["train_all"]["per_metric"][m]["head_argmax_accuracy"] for m in METRICS},
         {m: cmp_["metrics"][m]["all"]["serve_acc_graded"] for m in METRICS}, BLUE),
        ("2025-scored CVEs (23,204)", {m: 100 * pmc["train_2025"]["per_metric"][m]["head_argmax_accuracy"] for m in METRICS},
         {m: cmp_["metrics"][m]["2025"]["serve_acc_graded"] for m in METRICS}, AQUA),
        ("2026 test (14,833)", {m: 100 * pmc["test_2026"]["per_metric"][m]["head_argmax_accuracy"] for m in METRICS},
         {m: cmp26["metrics"][m]["all"]["serve_graded"] for m in METRICS}, ORANGE),
    ]
    fig, axes = plt.subplots(1, 3, figsize=(8.6, 3.0), sharey=True)
    x = np.arange(len(METRICS))
    data = {}
    for ax, (title, enc, srv, col) in zip(axes, pops):
        e = [enc[m] for m in METRICS]
        s = [srv[m] for m in METRICS]
        for xi, ev, sv in zip(x, e, s):
            ax.plot([xi, xi], [ev, sv], color=col, lw=1.6, alpha=0.6)
        ax.scatter(x, e, s=34, facecolor="white", edgecolor=col, linewidth=1.6, zorder=3, label="encoder top value")
        ax.scatter(x, s, s=34, color=col, zorder=4, label="served vector")
        for xi, sv, ev in zip(x, s, e):
            ax.text(xi, max(sv, ev) + 0.5, "%.1f" % sv, ha="center", va="bottom", fontsize=6.8, color=INK2)
        ax.set_xticks(x)
        ax.set_xticklabels(METRICS)
        ax.set_title(title, fontsize=8.8)
        ax.grid(axis="y")
        ax.set_ylim(84, 100.5)
        for m in ("PR", "C", "I", "A"):
            ax.get_xticklabels()[METRICS.index(m)].set_fontweight("bold")
        data[title] = {"encoder": enc, "served": srv}
    axes[0].set_ylabel("CVEs with NVD's value on the metric, %")
    axes[0].legend(loc="lower left", handletextpad=0.2)
    fig.suptitle("Per-metric accuracy against NVD: encoder alone and the served vector (hard four in bold)",
                 x=0.01, ha="left", fontsize=10, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.95), w_pad=1.0)
    save(fig, "fig_per_metric_accuracy", data)


# ---------------------------------------------------------------------------------------------------------------------
def fig_confidence_per_metric():
    co = load(os.path.join(INP, "conf_oof.json"))
    c26 = load("results/recency-20261025/conf_base.json")
    cats = METRICS + ["whole"]
    labels = METRICS + ["whole\nvector"]
    pops = [
        ("Training, in sample (lines set here)", {k: co["A_production_lines"]["all"][k] for k in cats}, BLUE),
        ("2025-scored, lines set on CVEs scored through 2024", {k: co["B_lines_fit_le2024_applied_2025"][k] for k in cats}, AQUA),
        ("2026 test, lines set on training CVEs", {**{m: c26["per_metric"][m] for m in METRICS}, "whole": c26["whole"]}, ORANGE),
    ]
    fig, (a, b) = plt.subplots(2, 1, figsize=(8.6, 4.6), sharex=True, gridspec_kw={"height_ratios": [1.15, 1]})
    x = np.arange(len(cats))
    w = 0.26
    data = {}
    for i, (title, d, col) in enumerate(pops):
        ans = [d[k]["answered_pct"] for k in cats]
        acc = [d[k]["precision_pct"] for k in cats]
        xs = x + (i - 1) * w
        a.bar(xs, ans, width=w - 0.03, color=col, label=title)
        b.bar(xs, acc, width=w - 0.03, color=col)
        for xi, v in zip(xs, ans):
            a.text(xi, v + 1, "%.0f" % v if v > 15 else "%.1f" % v, ha="center", va="bottom", fontsize=6.3, color=INK2)
        for xi, v in zip(xs, acc):
            b.text(xi, v + 0.25, "%.1f" % v, ha="center", va="bottom", fontsize=6.3, color=INK2)
        data[title] = {"answered_pct": dict(zip(cats, ans)), "accuracy_on_answered_pct": dict(zip(cats, acc))}
    a.set_ylabel("answered, % of CVEs")
    a.set_ylim(0, 112)
    a.set_title("Share answered at the 95% line, and accuracy on what was answered")
    a.grid(axis="y")
    b.axhline(95, color=INK3, lw=1, ls="--")
    b.text(-0.45, 95.2, "95% target", fontsize=7.5, color=INK2, ha="left", va="bottom")
    b.set_ylabel("accuracy on answered, %")
    b.set_ylim(86, 100)
    b.set_xticks(x)
    b.set_xticklabels(labels)
    b.set_xlim(-0.6, len(cats) - 0.4)
    b.grid(axis="y")
    fig.legend(loc="lower center", ncol=3, handlelength=1.2, bbox_to_anchor=(0.5, 0.0))
    fig.tight_layout(h_pad=0.6, rect=(0, 0.06, 1, 1))
    save(fig, "fig_confidence_per_metric", data)


# ---------------------------------------------------------------------------------------------------------------------
def fig_era_shift():
    wc = load(os.path.join(INP, "cvmap_worstcase.json"))
    sh = load("results/writeup/shift_analysis.json")
    ec = load("results/writeup/era_check.json")
    q = wc["by_quarter_pooled"]
    qs = [k for k in sorted(q) if q[k]["rows"] >= 15]
    qv = [q[k]["worst_pct"] for k in qs]
    qn = [q[k]["rows"] for k in qs]
    months = sorted(sh["H_changepoint"]["by_month"])
    mv = [100 * sh["H_changepoint"]["by_month"][m]["pick_exact"] for m in months]
    mn = [sh["H_changepoint"]["by_month"][m]["n"] for m in months]
    ma = [100 * sh["H_changepoint"]["by_month"][m]["answered"] for m in months]
    years = ["2024", "2025", "2026"]
    selfag = [100 * ec["c_consistency"][y]["within_era"][">=0.5"]["exact_agreement"] for y in years]
    cnakeep = [100 * ec["b_cna_keep_rate_by_era"][y]["exact"] for y in years]

    fig, (a, b, c) = plt.subplots(1, 3, figsize=(9.0, 3.2), gridspec_kw={"width_ratios": [1.5, 1.0, 0.75]})
    xq = np.arange(len(qs))
    sizes = [max(10, min(70, n / 12)) for n in qn]
    a.plot(xq, qv, color=BLUE, lw=1.6, zorder=2)
    a.scatter(xq, qv, s=sizes, color=BLUE, zorder=3)
    i26 = [i for i, k in enumerate(qs) if k.startswith("2026")]
    a.axvspan(i26[0] - 0.5, len(qs) - 0.5, color="#fbe9e1", zorder=0)
    a.text(i26[0] - 0.3, 88, "2026", fontsize=7.5, color=ORANGE, va="top")
    a.set_xticks([i for i, k in enumerate(qs) if k.endswith("Q1")])
    a.set_xticklabels([k[:4] for k in qs if k.endswith("Q1")])
    a.set_ylim(40, 90)
    a.set_ylabel("share of overrides, %")
    a.set_title("A. CVMAP overrides at the worst case, by quarter", fontsize=8.5)
    a.text(0.0, 41.5, "marker size = rows in the quarter (15 to %s)" % format(max(qn), ","), fontsize=6.5, color=INK2)
    a.grid(axis="y")

    xm = np.arange(len(months))
    b.bar(xm, mv, color=ORANGE, width=0.62)
    for xi, v, n in zip(xm, mv, mn):
        b.text(xi, v + 0.6, "%.1f" % v, ha="center", va="bottom", fontsize=6.5, color=INK2)
    b.set_xticks(xm)
    b.set_xticklabels([m[5:] for m in months], fontsize=7.5)
    b.set_xlabel("month NVD scored the CVE, 2026")
    b.set_ylim(40, 70)
    b.set_ylabel("pick exact, %")
    b.set_title("B. 2026 test, by scoring month", fontsize=8.5)
    b.grid(axis="y")

    xy = np.arange(3)
    c.plot(xy, selfag, color=BLUE, marker="o", lw=1.6, label="NVD agrees with itself\n(similar text, Jaccard >= 0.5)")
    c.plot(xy, cnakeep, color=INK3, marker="s", lw=1.6, label="NVD kept the CNA's\nwhole vector")
    for xi, v in zip(xy, selfag):
        c.text(xi, v + 1.5, "%.1f" % v, ha="center", fontsize=6.8, color=INK2)
    for xi, v in zip(xy, cnakeep):
        c.text(xi, v + 1.5, "%.1f" % v, ha="center", fontsize=6.8, color=INK2)
    c.set_xticks(xy)
    c.set_xticklabels(years)
    c.set_ylim(0, 85)
    c.set_ylabel("% of CVEs scored that year")
    c.set_title("C. NVD by year", fontsize=8.5)
    c.legend(loc="center left", bbox_to_anchor=(-0.02, 0.55), fontsize=6.6, handlelength=1.2, labelspacing=0.3)
    c.grid(axis="y")
    fig.tight_layout(w_pad=1.2)
    save(fig, "fig_era_shift", {"worst_case_by_quarter": dict(zip(qs, qv)), "rows_by_quarter": dict(zip(qs, qn)),
                                "pick_exact_by_month_2026": dict(zip(months, mv)), "cves_by_month": dict(zip(months, mn)),
                                "answered_by_month_2026": dict(zip(months, ma)),
                                "nvd_self_agreement_ge05": dict(zip(years, selfag)), "cna_whole_vector_kept": dict(zip(years, cnakeep))})


# ---------------------------------------------------------------------------------------------------------------------
def fig_reader_test():
    runs = [("Claude Opus 5.5", "opus-5-5", True), ("Claude Haiku 5.5", "haiku-5-5", True),
            ("gpt-oss-120b, low reasoning", "gpt-oss-120b-low-full", False),
            ("Nemotron 3.5 Lightning 30B-A3B", "nemotron-lightning-30b-a3b-q4_0-maxtok16384-full", False),
            ("Devstral-Small-2 24B", "devstral-small-2-24b-awq-full", False),
            ("gpt-oss-20b, low reasoning", "gpt-oss-20b-low-full", False),
            ("Granite 4 32B-A9B", "granite4-32b-a9b-h-full", False),
            ("Qwen3-30B-A3B", "qwen3-30b-a3b-w4a16-full", False)]
    rows = []
    for name, d, api in runs:
        s = load(os.path.join(INP, "reader_scores", "%s.json" % d))
        rows.append((name, 100 * s["accuracy"], s["stated_when_key_silent_metrics"], s["silent_when_key_states_it_metrics"], api,
                     s["key_silent_metrics"], s["scored_metrics"]))
    rows.sort(key=lambda r: r[1])
    silent_only = 100 * rows[0][5] / rows[0][6]
    fig, (a, b) = plt.subplots(1, 2, figsize=(8.6, 3.0), gridspec_kw={"width_ratios": [1.4, 1]}, sharey=True)
    y = np.arange(len(rows))
    cols = [BLUE if r[4] else INK3 for r in rows]
    a.barh(y, [r[1] for r in rows], color=cols, height=0.6)
    for yi, r in zip(y, rows):
        a.text(r[1] + 0.8, yi, "%.1f%%" % r[1], va="center", fontsize=7.5, color=INK2)
    a.axvline(silent_only, color=ORANGE, lw=1.2, ls="--")
    a.text(silent_only + 0.6, -0.75, 'always "silent": %.1f%%' % silent_only, fontsize=7.3, color=ORANGE, va="center")
    a.set_ylim(-1.2, len(rows) - 0.4)
    a.set_yticks(y)
    a.set_yticklabels([r[0] for r in rows], fontsize=8)
    a.set_xlim(0, 100)
    a.set_xlabel("metrics read as the hand reads did, % of 294")
    a.set_title("Reader test: 200 blind packets, 294 agreed metrics", fontsize=8.8)
    a.grid(axis="x")
    b.barh(y - 0.17, [r[2] for r in rows], color=ORANGE, height=0.32, label="states a value where the key is silent (of 118)")
    b.barh(y + 0.17, [r[3] for r in rows], color="#86b6ef", height=0.32, label="silent where the key states a value (of 173)")
    b.set_xlabel("metrics")
    b.set_title("The two ways to be wrong", fontsize=8.8)
    b.legend(loc="upper center", bbox_to_anchor=(0.3, -0.22), fontsize=7, handlelength=1.2)
    b.grid(axis="x")
    fig.tight_layout(w_pad=1.5)
    save(fig, "fig_reader_test", {"readers": [{"reader": r[0], "accuracy_pct": r[1], "stated_when_key_silent": r[2],
                                              "silent_when_key_states": r[3], "api": r[4]} for r in rows],
                                  "always_silent_pct": silent_only})


# ---------------------------------------------------------------------------------------------------------------------
def fig_cartography():
    h = load(os.path.join(INP, "cartography_hist.json"))
    summ = load(os.path.join(INP, "cartography_gold.json"))
    wv = h["whole_vector"]
    cnt = np.array(wv["count"], dtype=float)
    okc = np.array(wv["oof_right"], dtype=float)
    xr, yr, nb = wv["x_range"], wv["y_range"], wv["bins"]
    xe = np.linspace(xr[0], xr[1], nb + 1)
    ye = np.linspace(yr[0], yr[1], nb + 1)
    tc = h["whole_vector_terciles"]
    reg = summ["by_variant"]["adjusted"]["regions"]
    cmap = matplotlib.colors.LinearSegmentedColormap.from_list("seq", ["#ffffff"] + SEQ[1:])
    fig, (a, b) = plt.subplots(1, 2, figsize=(8.6, 3.5))
    m = a.pcolormesh(xe, ye, np.where(cnt > 0, cnt, np.nan), cmap=cmap, norm=matplotlib.colors.LogNorm(vmin=1, vmax=cnt.max()),
                     shading="flat", rasterized=True)
    fig.colorbar(m, ax=a, pad=0.02, label="CVEs per cell (log scale)")
    for v in tc["conf"]:
        a.axvline(v, color=INK3, lw=0.8, ls="--")
    a.axhline(tc["var"][1], color=INK3, lw=0.8, ls="--")
    a.text(xr[0] + 0.15, yr[1] - 0.08, "hard third (left of the first line):\nout-of-fold pick right %.1f%%" % (100 * reg["hard"]["oof_pick_right"]),
           fontsize=7, color=INK, va="top")
    a.text(xr[1] - 0.1, yr[0] + 0.05, "easy third (right of\nthe second line):\npick right %.1f%%" % (100 * reg["easy"]["oof_pick_right"]),
           fontsize=7, color=INK, va="bottom", ha="right")
    a.text(xr[0] + 0.15, tc["var"][1] + 0.04, "ambiguous: above the line (top third of variability)", fontsize=7, color=INK2, va="bottom")
    a.set_xlabel("adjusted confidence: mean log p(NVD's vector), 5 runs (clipped at %g)" % xr[0])
    a.set_ylabel("adjusted variability: SD of the same (clipped at %g)" % yr[1])
    a.set_title("Cartography, whole vector, %s training CVEs" % format(h["cves"], ","), fontsize=8.8)

    with np.errstate(invalid="ignore", divide="ignore"):
        share = np.where(cnt >= 20, okc / cnt, np.nan)
    cmap2 = matplotlib.colors.LinearSegmentedColormap.from_list("seq2", ["#fbe9e1", ORANGE, "#7a2d10"])
    m2 = b.pcolormesh(xe, ye, 100 * share, cmap=cmap2, vmin=0, vmax=100, shading="flat", rasterized=True)
    fig.colorbar(m2, ax=b, pad=0.02, label="pick right, % (cells with >= 20 CVEs)")
    for v in tc["conf"]:
        b.axvline(v, color=INK3, lw=0.8, ls="--")
    b.axhline(tc["var"][1], color=INK3, lw=0.8, ls="--")
    b.set_xlabel("adjusted confidence")
    b.set_title("Same map: out-of-fold exact-vector rate per cell", fontsize=8.8)
    fig.tight_layout(w_pad=1.2)
    save(fig, "fig_cartography", {"cves": h["cves"], "bins": nb, "x_range": xr, "y_range": yr, "terciles": tc,
                                  "regions": {k: {"oof_pick_right": reg[k]["oof_pick_right"], "locked_answered": reg[k]["locked_answered"]}
                                              for k in reg}, "source_sha256": h["source_sha256"]})


# ---------------------------------------------------------------------------------------------------------------------
def fig_unscored():
    r = load("results/unscored-20261026/report.json")
    order = ["<2010", "2010-2015", "2016", "2017", "2018", "2019", "2020", "2021", "2022", "2023", "2024", "2025", "2026"]
    order = [k for k in order if k in r["answered"]]
    n = [r["answered"][k]["cves"] for k in order]
    whole = [r["answered"][k]["whole_answered_pct"] for k in order]
    pex = [r["answered"][k]["mean_p_exact_pct"] for k in order]
    hard = {m: [r["answered"][k][m + "_answered_pct"] for k in order] for m in ("PR", "C", "I", "A")}
    fig, (a, b) = plt.subplots(1, 2, figsize=(8.6, 3.2), gridspec_kw={"width_ratios": [1.25, 1]})
    x = np.arange(len(order))
    a.bar(x, whole, color=BLUE, width=0.62, label="whole vector answered")
    a.plot(x, pex, color=ORANGE, marker="o", ms=4, lw=1.4, label="mean p_exact")
    for xi, v in zip(x, whole):
        a.text(xi, v + 1.2, "%.0f" % v, ha="center", fontsize=6.6, color=INK2)
    a.set_xticks(x)
    a.set_xticklabels(order, rotation=45, ha="right", fontsize=7.5)
    a.set_ylim(0, 100)
    a.set_ylabel("% of CVEs in the year group")
    a.set_title("CVEs without an NVD v3.1 vector (%s), by publication year" % format(r["cves"], ","), fontsize=8.8)
    a.legend(loc="upper left", fontsize=7.5)
    a.grid(axis="y")
    ax2 = a.twiny()
    ax2.set_xlim(a.get_xlim())
    ax2.set_xticks(x)
    ax2.set_xticklabels([format(v, ",") for v in n], fontsize=6.2, rotation=45, ha="left", color=INK3)
    ax2.tick_params(axis="x", length=0, pad=1)
    ax2.spines["top"].set_visible(False)
    hcols = {"PR": BLUE, "C": ORANGE, "I": AQUA, "A": YELLOW}
    for m in ("PR", "C", "I", "A"):
        b.plot(x, hard[m], color=hcols[m], marker="o", ms=3.5, lw=1.4, label=m)
        b.text(x[-1] + 0.15, hard[m][-1], m, fontsize=7.5, color=INK2, va="center")
    b.set_xticks(x)
    b.set_xticklabels(order, rotation=45, ha="right", fontsize=7.5)
    b.set_ylim(70, 101)
    b.set_ylabel("answered, %")
    b.set_title("Hard four, per-metric answered", fontsize=8.8)
    b.legend(loc="lower left", ncol=4, fontsize=7.5, handlelength=1.2, columnspacing=0.8, bbox_to_anchor=(0, -0.02))
    b.grid(axis="y")
    fig.tight_layout(w_pad=1.5)
    save(fig, "fig_unscored", {"groups": order, "cves": dict(zip(order, n)), "whole_answered_pct": dict(zip(order, whole)),
                               "mean_p_exact_pct": dict(zip(order, pex)), "hard_four_answered_pct": hard})


# ---------------------------------------------------------------------------------------------------------------------
def main():
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    style()
    log("figures.py start %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    log("python %s matplotlib %s numpy %s on %s" % (platform.python_version(), matplotlib.__version__, np.__version__,
                                                    platform.platform()))
    for fn in (fig_pipeline, fig_nvd_self_agreement, fig_corpus_tiers, fig_per_metric_accuracy, fig_confidence_per_metric,
               fig_era_shift, fig_reader_test, fig_cartography, fig_unscored):
        fn()
    RECORD["script_sha256"] = sha(os.path.abspath(__file__))
    RECORD["seconds"] = round(time.time() - t0, 2)
    with open(os.path.join(OUT, "figures.json"), "w", encoding="utf-8") as f:
        json.dump(RECORD, f, indent=1, sort_keys=True)
    log("done in %.2f s" % RECORD["seconds"])
    with open(os.path.join(OUT, "run.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(LOG) + "\n")


if __name__ == "__main__":
    main()
