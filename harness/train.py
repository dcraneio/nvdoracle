#!/usr/bin/env python3
"""Fine-tune an encoder with eight CVSS 3.1 base-metric heads on NVD labels.

The gold run's code (4607906c) plus three additions used to score the CVEs NVD has not scored. None of them changes behavior for
a single label file whose rows all carry a vector, at the default rescore precision (the gold configs):
  - labels and cna_asof may each be a list of files, read in order (the CVEs NVD has not scored come from their own files);
  - rows without an NVD vector are scored but carry no label: y = -1 for every metric (never used by prediction), gold None in the
    predictions, and they are left out of the accuracy figures and the data accounting value counts;
  - rescore_precision ("fp32" default, as before; or "bf16"): the precision of the post-training val / CTI-VSP rescore, written to
    final/best_<precision>/ (bf16 = autocast as the held-out fold scoring).

Usage (inside the pinned training image, on the GPU host):
  python3 harness/train.py <config.json>                 # single GPU
  torchrun --nproc_per_node 2 harness/train.py <config.json>   # both GPUs: FSDP if fsdp is true, else DDP
  ... harness/train.py <config.json> --score-only <weights.safetensors>   # no training: post-training scoring of
      saved weights (fp32 val/CTI-VSP rescore if fp32_rescore, training-set predictions if train_set_predictions)

The config is the complete run definition; the fully resolved version (every default
filled in) is written into the run directory before training starts. Nothing is
computed from the test split: this script never reads it.

Run directory (config["out_dir"]):
  manifest.json          code/input/model/environment hashes, resolved config, seeds
  data_accounting.json   per-split counts per metric value, token-length histogram, truncation
  train_log.jsonl        every log_every steps: losses (total + per head), lr, grad norm,
                         throughput, step/data-wait time, peak memory, non-finite counters
  console.log            full stdout/stderr mirror, flushed per write
  evals/step_<N>/        at every evaluation point: val and CTI-VSP predictions
                         (probs.npz + preds.jsonl.gz), metrics.json, weights (safetensors) + sha256
  ckpt_last/             optimizer/scheduler/RNG/step state for resume (overwritten)
  final/                 training-set predictions, determinism check, summary.json
Ctrl+C: finishes the current step, writes ckpt_last, exits 130. --resume continues from it.
"""
import collections, contextlib, datetime, gzip, hashlib, json, math, os, platform, random, signal, subprocess, sys, time

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "analysis"))
import cvss31  # noqa: E402

# Config paths may start from ${NVDORACLE_DATA} (inputs), ${NVDORACLE_WORK} (runs) or ${HF_HOME} (model snapshots): the environment
# variable, else <repo>/data, <repo>/work and ~/.cache/huggingface (analysis/paths.py; launch.sh passes all three into the container).
PATH_ROOTS = {"NVDORACLE_DATA": os.path.join(REPO, "data"), "NVDORACLE_WORK": os.path.join(REPO, "work"),
              "HF_HOME": os.path.join(os.path.expanduser("~"), ".cache", "huggingface")}


def resolve_paths(v):
    if isinstance(v, str):
        for k, d in PATH_ROOTS.items():
            v = v.replace("${%s}" % k, os.environ.get(k) or d)
        return os.path.expanduser(v) if v.startswith("~") else v
    if isinstance(v, list):
        return [resolve_paths(x) for x in v]
    if isinstance(v, dict):
        return {k: resolve_paths(x) for k, x in v.items()}
    return v

VALUES = {"AV": ["N", "A", "L", "P"], "AC": ["L", "H"], "PR": ["N", "L", "H"], "UI": ["N", "R"],
          "S": ["U", "C"], "C": ["H", "L", "N"], "I": ["H", "L", "N"], "A": ["H", "L", "N"]}
METRICS = cvss31.METRICS
DEFAULTS = {
    "model_path": None, "model_name": None, "trust_remote_code": False, "extra_pythonpath": None,
    "labels": None, "split": None, "ctivsp_eval": True,
    "max_len": 4096, "pooling": "mean", "pre_head": "none", "head_dropout": 0.0,
    "lr": 3e-5, "head_lr": None, "weight_decay": 0.01, "betas": [0.9, 0.999], "eps": 1e-8,
    "layer_lr_decay": 1.0, "warmup_frac": 0.06, "schedule": "linear",
    "epochs": 3, "max_steps": None, "batch_size": 32, "max_tokens_per_batch": None, "eval_max_tokens": None, "max_grad_norm": 1.0,
    "label_smoothing": 0.0, "class_weighting": "none", "bf16": True, "grad_checkpointing": False,
    "fsdp": False, "eval_every": 1000, "eval_batch_size": 128, "log_every": 25,
    "save_weights_every_eval": True, "keep_weights": "best", "train_subset": None, "val_subset": None,
    "train_set_predictions": True, "determinism_check": False, "fp32_rescore": True, "rescore_precision": "fp32",
    "tok_cache_dir": None, "train_pred_subset": None, "train_pred_precision": "fp32", "log_per_cve": True, "save_pooled": False,
    "seed": 20260926, "out_dir": None, "git_commit": None, "image_digest": None,
    "prometheus": "http://localhost:9090",
    "sections": None, "section_tok_cache": None, "section_order": None, "section_cap": None, "section_stage_rank": None, "section_dedup": False, "section_dup_file": None,
    # section_order "evidence" (2026-10-10, not yet used in any run): CVE-specific sections before shared/table-row text,
    # then by section_stage_rank, then shortest first. Nothing is cut when the whole sequence fits max_len; when it would not, the
    # space left after the description (and CNA line) is shared fairly across the CVE's sections (equal per-section allowance, unused
    # allowance redistributed), each section keeping its head. section_stage_caps[stage] / section_cap, when set, are hard upper bounds
    # applied in either case. With section_source_label, each section is preceded by "Source: <stage> | <host>:".
    "section_stage_caps": None, "section_source_label": False,
    # recency weighting, half-life 2 years toward the val year; per-CVE loss weight 2^-((target - era) / half_life),
    # normalized to mean 1 over the training rows; val/ctivsp unweighted. None = off.
    "recency_half_life": None, "recency_target_year": None, "recency_field": "era",
    # the CNA vector as of NVD's first scoring (cna-asof file) as one input line after the description:
    # "CNA vector (as of NVD scoring): AV:N/AC:L/..." + [SEP], before the reference sections; omitted when there is none.
    "cna_asof": None, "cna_input": False,
    # recipe run 2026-10-06: publication-time metadata as one input line after the description (and after the
    # CNA line when that is on): "Assigner: <source> | CWE: <cwe_cna, comma-joined> | Product: <cvelist Affected vendor product>" + [SEP];
    # parts with no value are left out; built by analysis/extract_meta_line.py. False = off.
    "meta_file": None, "meta_input": False,
    # recipe run 2026-10-06: whole-vector head. The top-K vectors by joint metric probability (metric heads detached) are scored by a
    # small MLP over [projected pooled vector; 22-dim one-hot of the candidate; its joint log-prob relative to the top]; in training
    # the gold vector replaces the K-th candidate when absent; loss = vector_head_weight * cross-entropy over the K, added to the
    # metric losses. Reported next to the metric-head pick (vh_ fields); checkpoints are still chosen by the metric-head pick. 0 = off.
    "vector_head_k": 0, "vector_head_hidden": 256, "vector_head_weight": 1.0,
    # cross-fit: cv_folds folds over the train split; fold cv_fold is held out of training and scored after it
    # at heldout_precision (saved under final/heldout_<precision>/). Folds group CVEs by (assigner, publication date) so batch
    # siblings share a fold; groups are dealt largest first to the smallest fold (ties by sha256 of seed|group), deterministic.
    # Assignment written to cv_assignment.jsonl.gz. Recency weights are computed over the fold's training rows. None = off.
    "cv_folds": None, "cv_fold": None, "cv_meta": None, "heldout_precision": "bf16", "heldout_subset": None,
    # top-up: path to an earlier run's weights.safetensors; training starts from those weights with a
    # fresh optimizer and schedule (strict load: the architecture settings must match the saved run). Ignored on --resume. None = off.
    "init_weights": None,
}
STOP = {"flag": False}


# ---------------------------------------------------------------- utilities
def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha_file(p, chunk=1 << 24):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


class Tee:
    def __init__(self, stream, handle):
        self.s, self.h = stream, handle

    def write(self, t):
        self.s.write(t); self.h.write(t); self.s.flush(); self.h.flush(); return len(t)

    def flush(self):
        self.s.flush(); self.h.flush()

    def isatty(self):
        return False

    def __getattr__(self, name):
        return getattr(self.s, name)


def dist_info():
    if "WORLD_SIZE" in os.environ and int(os.environ["WORLD_SIZE"]) > 1:
        return int(os.environ["RANK"]), int(os.environ["WORLD_SIZE"]), int(os.environ["LOCAL_RANK"])
    return 0, 1, 0


def seed_all(s):
    random.seed(s); np.random.seed(s); torch.manual_seed(s); torch.cuda.manual_seed_all(s)


def run_cmd(c):
    try:
        return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return "ERROR: %r" % e


# ---------------------------------------------------------------- data
def paths_of(x):
    return list(x) if isinstance(x, (list, tuple)) else [x]


def sha_files(x):
    ps = paths_of(x)
    return sha_file(ps[0]) if len(ps) == 1 else hashlib.sha256("".join(sha_file(p) for p in ps).encode()).hexdigest()


def label_lines(x):
    for p in paths_of(x):
        for l in gzip.open(p, "rt", encoding="utf-8"):
            yield l


def load_rows(cfg):
    split = json.load(open(cfg["split"], encoding="utf-8"))
    want = {k: set(split["ids"][k]) for k in ("train", "val", "ctivsp")}
    rows = {k: [] for k in want}
    for l in label_lines(cfg["labels"]):
        r = json.loads(l)
        for k, ids in want.items():
            if r["id"] in ids:
                if r.get("vector"):
                    m = cvss31.parse(r["vector"])
                    r["y"] = [VALUES[x].index(m[x]) for x in METRICS]
                else:  # not scored by NVD: scored here, never labeled
                    r["y"] = [-1] * len(METRICS)
                rows[k].append(r)
    for k in rows:
        rows[k].sort(key=lambda r: r["id"])
    if cfg.get("cv_folds"):
        rows["train"], rows["heldout"], rows["_cv"] = cv_split(rows["train"], cfg)
    rng = random.Random(cfg["seed"])
    if cfg["train_subset"]:
        rows["train"] = rng.sample(rows["train"], cfg["train_subset"])
    if cfg["val_subset"]:
        rows["val"] = rng.sample(rows["val"], cfg["val_subset"]); rows["val"].sort(key=lambda r: r["id"])
    if cfg.get("heldout_subset") and rows.get("heldout"):
        rows["heldout"] = rng.sample(rows["heldout"], cfg["heldout_subset"]); rows["heldout"].sort(key=lambda r: r["id"])
    if not cfg["ctivsp_eval"]:
        rows["ctivsp"] = []
    cv = rows.pop("_cv", None)
    for k in rows:
        for r in rows[k]:
            r["w"] = 1.0
    if cfg.get("recency_half_life"):
        h, tgt, fld = float(cfg["recency_half_life"]), int(cfg["recency_target_year"]), cfg["recency_field"]
        raw = [2.0 ** (-(tgt - int(r[fld])) / h) for r in rows["train"]]
        mean = sum(raw) / len(raw)
        for r, w in zip(rows["train"], raw):
            r["w"] = w / mean
        by = collections.defaultdict(list)
        for r in rows["train"]:
            by[str(r[fld])].append(r["w"])
        ess = sum(r["w"] for r in rows["train"]) ** 2 / sum(r["w"] ** 2 for r in rows["train"])
        print("recency weights (half-life %g, target %d): %s; effective sample size %.0f of %d" % (
            h, tgt, {y: [round(v[0], 4), len(v)] for y, v in sorted(by.items())}, ess, len(rows["train"])), flush=True)
    if cv is not None:
        rows["_cv"] = cv
    return rows


def cv_split(train, cfg):
    """Split train rows into (training rows, held-out fold rows, assignment list). Groups = (assigner from cv_meta, published date)."""
    k, K = int(cfg["cv_fold"]), int(cfg["cv_folds"])
    if not 0 <= k < K: raise SystemExit("cv_fold must be in [0, cv_folds)")
    src = {}
    for l in gzip.open(cfg["cv_meta"], "rt", encoding="utf-8"):
        r = json.loads(l); src[r["id"]] = r.get("source") or ""
    groups = collections.defaultdict(list)
    for r in train:
        groups["%s|%s" % (src.get(r["id"], ""), r["published"][:10])].append(r["id"])
    order = sorted(groups, key=lambda g: (-len(groups[g]), hashlib.sha256(("%s|%s" % (cfg["seed"], g)).encode()).hexdigest()))
    size = [0] * K; fold_of = {}
    for g in order:
        f = min(range(K), key=lambda i: (size[i], i)); size[f] += len(groups[g])
        for c in groups[g]: fold_of[c] = (f, g)
    tr = [r for r in train if fold_of[r["id"]][0] != k]; ho = [r for r in train if fold_of[r["id"]][0] == k]
    print("cross-fit: fold %d of %d, %d groups, fold sizes %s, training rows %d, held-out rows %d" % (k, K, len(groups), size, len(tr), len(ho)), flush=True)
    return tr, ho, [(c, f, g) for c, (f, g) in sorted(fold_of.items())]


def tokenizer_hash(model_path):
    h = hashlib.sha256()
    for f in sorted(os.listdir(model_path)):
        if f.startswith(("tokenizer", "vocab", "special_tokens", "spiece")):
            h.update(f.encode()); h.update(open(os.path.join(model_path, f), "rb").read())
    return h.hexdigest()


def full_token_ids(tok, cfg):
    """Untruncated token ids for every CVE in the labels file, computed once per
    (tokenizer files, labels file) and cached as a pickle keyed by both hashes."""
    import pickle
    key = hashlib.sha256((tokenizer_hash(cfg["model_path"]) + sha_files(cfg["labels"])).encode()).hexdigest()[:24]
    path = os.path.join(cfg["tok_cache_dir"], "full_ids_%s.pkl" % key) if cfg["tok_cache_dir"] else None
    if path and os.path.exists(path):
        return pickle.load(open(path, "rb")), path, True
    ids, texts = [], []
    for l in label_lines(cfg["labels"]):
        r = json.loads(l); ids.append(r["id"]); texts.append(r["desc"])
    full = tok(texts, truncation=False, add_special_tokens=True)["input_ids"]
    table = dict(zip(ids, full))
    if path:
        os.makedirs(cfg["tok_cache_dir"], exist_ok=True)
        tmp = "%s.%d.part" % (path, os.getpid())
        pickle.dump(table, open(tmp, "wb")); os.replace(tmp, path)
    return table, path, False


def add_cna_line(table, cfg, tok):
    """Append each CVE's CNA vector as of NVD's first scoring (cna-asof file; rows with cna_asof null get nothing) as one line
    after the description ids, ending with [SEP]; sections, when on, follow it. Returns (table, count by presence)."""
    texts = {}
    for l in label_lines(cfg["cna_asof"]):
        r = json.loads(l); a = r.get("cna_asof")
        if r["id"] in table and a and a.get("vector"):
            v = a["vector"].split("/", 1)[1] if a["vector"].startswith("CVSS:") else a["vector"]  # cna-asof stores the bare AV:.. form
            texts[r["id"]] = "CNA vector (as of NVD scoring): " + v
    ids = list(texts); sep = tok.sep_token_id
    enc = tok([texts[c] for c in ids], add_special_tokens=False)["input_ids"] if ids else []
    for c, e in zip(ids, enc):
        table[c] = list(table[c]) + list(e) + [sep]
    return table, len(ids)


def add_meta_line(table, cfg, tok):
    """Append each CVE's metadata line (meta_file rows: id, assigner, cwe_cna, product) after the description ids (and the
    CNA line, when on), ending with [SEP]; sections, when on, follow it. Rows with no parts get nothing. Returns (table, count)."""
    texts = {}
    for l in gzip.open(cfg["meta_file"], "rt", encoding="utf-8"):
        r = json.loads(l)
        if r["id"] not in table: continue
        parts = []
        if r.get("assigner"): parts.append("Assigner: " + r["assigner"])
        if r.get("cwe_cna"): parts.append("CWE: " + ", ".join(r["cwe_cna"]))
        if r.get("product"): parts.append("Product: " + r["product"])
        if parts: texts[r["id"]] = " | ".join(parts)
    ids = list(texts); sep = tok.sep_token_id
    enc = tok([texts[c] for c in ids], add_special_tokens=False)["input_ids"] if ids else []
    for c, e in zip(ids, enc):
        table[c] = list(table[c]) + list(e) + [sep]
    return table, len(ids)


def add_sections(table, cfg, tok):
    """Append each CVE's reference sections (token ids from the section cache) after its description ids.
    Orders: agreement (stage rank, then shortest), shortest_first, capped (shortest, each cut to section_cap), evidence (CVE-specific
    before shared/table-row sections, then stage rank, then shortest; per-stage caps; optional source label per section)."""
    order = cfg.get("section_order")
    if order not in ("agreement", "shortest_first", "capped", "evidence"):
        raise SystemExit("section_order must be set (agreement | shortest_first | capped | evidence)")
    SHARED = ("shared_attributed", "shared", "table_row"); stage_caps = cfg.get("section_stage_caps") or {}
    label_on = bool(cfg.get("section_source_label")); label_ids = {}; max_len = int(cfg["max_len"])
    C = cfg["section_tok_cache"]; keys = open(os.path.join(C, "keys.txt")).read().split()
    offs = np.load(os.path.join(C, "offs.npy")); lens = np.load(os.path.join(C, "lens.npy"))
    ids_all = np.memmap(os.path.join(C, "ids.bin"), dtype=np.uint32, mode="r"); where = {k: i for i, k in enumerate(keys)}
    sep = tok.sep_token_id; rank = {st: i for i, st in enumerate(cfg.get("section_stage_rank") or [])}
    dedup = bool(cfg.get("section_dedup"))  # duplicates precomputed by dedup_sections.py (5-token shingle Jaccard >= 0.8 vs an earlier section of the same CVE)
    dups = set()
    if dedup:
        for l in gzip.open(cfg["section_dup_file"], "rt", encoding="utf-8"):
            x = json.loads(l); dups.add((x["cve"], x["key"], x["occ"]))
    per = {}; n_dups = 0; n_leak = 0; occ = collections.Counter(); LEAK_GUARD = cfg.get("section_leak_guard", True)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import cvss_leak
    for l in gzip.open(cfg["sections"], "rt", encoding="utf-8"):
        r = json.loads(l)
        if r["cve"] not in table: continue
        key = hashlib.sha1(r["text"].encode("utf-8")).hexdigest(); i = where.get(key)
        if i is None: continue  # not in the cache: tok_cache.py must be rerun after the sections stage
        o_ = occ[(r["cve"], key)]; occ[(r["cve"], key)] += 1  # nth copy of this text in the CVE (sections-file order)
        if (r["cve"], key, o_) in dups: n_dups += 1; continue
        if LEAK_GUARD and (cvss_leak.LEAK.search(r["text"]) or cvss_leak.BARE_VECTOR.search(r["text"])): n_leak += 1; continue  # guard: never feed a section carrying a CVSS vector
        per.setdefault(r["cve"], []).append((rank.get(r["stage"], len(rank)), int(lens[i]), i, r["stage"], r.get("host") or "",
                                             int(r.get("method") in SHARED)))
    added = 0
    for c, ss in per.items():
        if order == "evidence": ss.sort(key=lambda x: (x[5], x[0], x[1]))
        else: ss.sort(key=(lambda x: (x[0], x[1])) if order == "agreement" else (lambda x: x[1]))
        extra = []
        if order == "evidence":
            labs, segs = [], []
            for x in ss:
                seg = ids_all[offs[x[2]]:offs[x[2]] + x[1]].tolist()
                hard = stage_caps.get(x[3], cfg.get("section_cap"))
                if hard: seg = seg[:int(hard)]
                lab = []
                if label_on:
                    t_ = "Source: %s | %s:" % (x[3], x[4]) if x[4] else "Source: %s:" % x[3]
                    if t_ not in label_ids: label_ids[t_] = tok(t_, add_special_tokens=False)["input_ids"]
                    lab = list(label_ids[t_])
                labs.append(lab); segs.append(seg)
            room = max_len - 1 - len(table[c]) - sum(len(l_) + 1 for l_ in labs)  # 1 = closing token kept by tokenize()
            lens_ = [len(s_) for s_ in segs]
            if sum(lens_) > max(room, 0):
                lo, hi = 0, max(lens_)  # largest per-section allowance a with sum(min(len, a)) <= room
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if sum(min(l_, mid) for l_ in lens_) <= room: lo = mid
                    else: hi = mid - 1
                segs = [s_[:lo] for s_ in segs]
            for lab, seg in zip(labs, segs):
                extra += lab + seg + [sep]
        else:
            for x in ss:
                n, i = x[1], x[2]
                seg = ids_all[offs[i]:offs[i] + n].tolist()
                if order == "capped": seg = seg[:int(cfg["section_cap"])]
                extra += seg + [sep]
        table[c] = list(table[c]) + extra; added += 1
    print("near-duplicate sections dropped:", n_dups, "| sections dropped by the CVSS leak guard:", n_leak, flush=True)
    return table, added


def tokenize(table, rows, max_len):
    """Truncation as the tokenizer does it for one sequence: keep the first max_len-1 ids and
    the closing special token. (No training description exceeds 4,096 tokens.)"""
    for r in rows:
        f = table[r["id"]]
        r["full_len"] = len(f)
        r["ids"] = list(f) if len(f) <= max_len else list(f[:max_len - 1]) + [f[-1]]
    return sum(r["full_len"] > max_len for r in rows)


def accounting(rows, max_len):
    out = {}
    for k, rs in rows.items():
        c = {m: {v: 0 for v in VALUES[m]} for m in METRICS}
        for r in rs:
            if r["y"][0] < 0:
                continue
            for i, m in enumerate(METRICS):
                c[m][VALUES[m][r["y"][i]]] += 1
        lens = np.array([r["full_len"] for r in rs]) if rs else np.array([0])
        out[k] = {"n": len(rs), "value_counts": c, "truncated": int((lens > max_len).sum()),
                  "token_len": {q: int(np.percentile(lens, q)) for q in (50, 90, 99, 100)},
                  "token_len_hist": np.histogram(lens, bins=[0, 64, 128, 256, 512, 1024, 2048, 8192])[0].tolist()}
    return out


class Batches:
    """Length-bucketed shuffled batches (train) or ordered batches (eval), padded per batch."""

    def __init__(self, rows, bs, pad_id, shuffle, seed, rank=0, world=1, max_tokens=None):
        self.rows, self.bs, self.pad, self.shuffle, self.seed, self.rank, self.world = rows, bs, pad_id, shuffle, seed, rank, world
        self.max_tokens = max_tokens
        self.epoch = 0

    def pack(self, c):
        """Consecutive length-sorted indices -> batches of at most bs rows and, when set,
        at most max_tokens padded tokens (rows x longest row)."""
        out, cur, longest = [], [], 0
        for j in c:
            L = len(self.rows[j]["ids"])
            if cur and (len(cur) >= self.bs or (self.max_tokens and max(longest, L) * (len(cur) + 1) > self.max_tokens)):
                out.append(cur); cur, longest = [], 0
            cur.append(j); longest = max(longest, L)
        if cur:
            out.append(cur)
        return out

    def order(self):
        idx = list(range(len(self.rows)))
        if not self.shuffle:
            return self.pack(sorted(idx, key=lambda j: len(self.rows[j]["ids"])))
        return self.updates()

    def updates(self):
        """Training: every optimizer update is exactly bs CVEs in total across all ranks
        (length-bucketed, shuffled; the final partial group of an epoch is dropped). Each
        rank takes its share (group[rank::world]) and splits it into micro-batches that fit
        max_tokens; gradients are summed over micro-batches before the one update. With
        several ranks, the micro-batch count is equalized by zero-weight padding so every
        rank runs the same number of forward/backward passes."""
        rng = random.Random(self.seed + self.epoch)
        idx = list(range(len(self.rows))); rng.shuffle(idx)
        chunk, groups, carry = self.bs * 50, [], []
        for i in range(0, len(idx), chunk):
            c = sorted(carry + idx[i:i + chunk], key=lambda j: len(self.rows[j]["ids"]))
            full = len(c) - len(c) % self.bs
            groups += [c[k:k + self.bs] for k in range(0, full, self.bs)]
            carry = c[full:]
        rng.shuffle(groups)
        out = []
        for g in groups:
            shares = [g[r::self.world] for r in range(self.world)]
            micros = [self.pack_share(sh) for sh in shares]
            m = max(len(x) for x in micros)
            mine = micros[self.rank]
            weights = [1.0] * len(mine) + [0.0] * (m - len(mine))
            mine = mine + [mine[0][:1]] * (m - len(mine))
            out.append(list(zip(mine, weights)))
        return out

    def pack_share_cap(self, share, cap):
        saved = self.max_tokens; self.max_tokens = cap
        try:
            return self.pack_share(share)
        finally:
            self.max_tokens = saved

    def pack_share(self, share):
        share = sorted(share, key=lambda j: len(self.rows[j]["ids"]))
        saved = self.bs; self.bs = max(len(share), 1)
        try:
            return self.pack(share)
        finally:
            self.bs = saved

    def collate(self, b):
        L = max(len(self.rows[j]["ids"]) for j in b)
        ids = torch.full((len(b), L), self.pad, dtype=torch.long)
        mask = torch.zeros((len(b), L), dtype=torch.long)
        for i, j in enumerate(b):
            x = self.rows[j]["ids"]; ids[i, :len(x)] = torch.tensor(x); mask[i, :len(x)] = 1
        y = torch.tensor([self.rows[j]["y"] for j in b], dtype=torch.long)
        return ids, mask, y, b

    def __iter__(self):
        for b in self.order():
            if self.shuffle:
                yield [(self.collate(mb), w) for mb, w in b]
            else:
                yield self.collate(b)

    def __len__(self):
        return len(self.order())


# ---------------------------------------------------------------- model
class PreHead(nn.Module):
    """Each model family's own classification pre-head, placed before the eight linear heads.
    modernbert: dense -> GELU -> LayerNorm (ModernBertPredictionHead; weights loaded from the
                checkpoint's head.dense / head.norm, as ModernBertForSequenceClassification does)
    neobert:    dropout -> dense -> tanh -> dropout (NeoBERTForSequenceClassification; random init)
    none:       dropout only."""

    def __init__(self, kind, hidden, dropout, eps=1e-5):
        super().__init__()
        self.kind = kind
        self.drop = nn.Dropout(dropout)
        if kind == "modernbert":
            self.dense = nn.Linear(hidden, hidden, bias=False)
            self.norm = nn.LayerNorm(hidden, eps=eps, bias=False)
        elif kind == "neobert":
            self.dense = nn.Linear(hidden, hidden)
            nn.init.normal_(self.dense.weight, std=0.02); nn.init.zeros_(self.dense.bias)

    def forward(self, p):
        if self.kind == "modernbert":
            return self.drop(self.norm(F.gelu(self.dense(p))))
        if self.kind == "neobert":
            return self.drop(torch.tanh(self.dense(self.drop(p))))
        return self.drop(p)


class VectorHead(nn.Module):
    """Scores the top-K whole vectors (see DEFAULTS vector_head_k). Candidates come from the detached metric logits."""
    def __init__(self, hidden, k, width):
        super().__init__()
        import itertools
        sizes = [len(VALUES[m]) for m in METRICS]; self.k = k
        combos = torch.tensor(list(itertools.product(*[range(n) for n in sizes])), dtype=torch.long)  # 2592 x 8, vector_table order
        offs = np.cumsum([0] + sizes[:-1]); oh = torch.zeros(len(combos), sum(sizes))
        for i in range(len(sizes)):
            oh[torch.arange(len(combos)), combos[:, i] + int(offs[i])] = 1.0
        radix = [int(np.prod(sizes[i + 1:])) for i in range(len(sizes))]
        self.register_buffer("combos", combos, persistent=False); self.register_buffer("onehot", oh, persistent=False)
        self.register_buffer("radix", torch.tensor(radix, dtype=torch.long), persistent=False)
        self.proj = nn.Linear(hidden, width)
        self.mlp = nn.Sequential(nn.Linear(width + sum(sizes) + 1, width), nn.GELU(), nn.Linear(width, 1))

    def forward(self, p, out, y=None):
        with torch.no_grad():
            lp = [F.log_softmax(o.detach().float(), -1) for o in out]
            joint = sum(lp[i][:, self.combos[:, i]] for i in range(len(lp)))  # B x 2592
            sc, cand = joint.topk(self.k, dim=1)
            tgt = None
            if y is not None:
                g = (y.long() * self.radix).sum(1)
                miss = ~(cand == g[:, None]).any(1)
                cand[miss, -1] = g[miss]; sc = joint.gather(1, cand)
                tgt = (cand == g[:, None]).long().argmax(1)
            rel = ((sc - sc.max(1, keepdim=True).values).clamp(min=-20.0) / 5.0).unsqueeze(-1)
        z = self.proj(p).unsqueeze(1).expand(-1, self.k, -1)
        h = torch.cat([z, self.onehot[cand].to(z.dtype), rel.to(z.dtype)], -1)
        return cand, self.mlp(h).squeeze(-1), tgt


class Heads(nn.Module):
    def __init__(self, encoder, hidden, pooling, dropout, pre_head="none", vector_head_k=0, vector_head_hidden=256):
        super().__init__()
        self.encoder, self.pooling = encoder, pooling
        self.pre = PreHead(pre_head, hidden, dropout, getattr(encoder.config, "norm_eps", 1e-5))
        self.heads = nn.ModuleList([nn.Linear(hidden, len(VALUES[m])) for m in METRICS])
        self.vhead = VectorHead(hidden, vector_head_k, vector_head_hidden) if vector_head_k else None

    def forward(self, ids, mask, return_pooled=False, y=None):
        """Returns the 8 metric logits; with the vector head on, a 9th element (cand ids B x K, scores B x K, target or None)."""
        h = self.encoder(input_ids=ids, attention_mask=mask).last_hidden_state
        if self.pooling == "cls":
            p = h[:, 0]
        else:
            # masked_fill, not multiply: some encoders emit NaN at padded positions
            h = h.masked_fill(mask.unsqueeze(-1) == 0, 0)
            p = h.sum(1) / mask.sum(1, keepdim=True).clamp(min=1).to(h.dtype)
        p = self.pre(p.float())
        out = [hd(p) for hd in self.heads]
        if self.vhead is not None:
            out = out + [self.vhead(p, out, y)]
        return (out, p) if return_pooled else out


def build(cfg):
    from transformers import AutoModel, AutoTokenizer
    if cfg["extra_pythonpath"]:
        sys.path.insert(0, cfg["extra_pythonpath"])
    tok = AutoTokenizer.from_pretrained(cfg["model_path"], trust_remote_code=cfg["trust_remote_code"])
    enc, info = AutoModel.from_pretrained(cfg["model_path"], trust_remote_code=cfg["trust_remote_code"],
                                          output_loading_info=True)
    hidden = enc.config.hidden_size
    load_info = {k: sorted(v) if isinstance(v, (list, set)) else str(v) for k, v in info.items()}
    # Non-persistent rotary buffers built in remote-code __init__ are not in the checkpoint;
    # recent transformers can leave them unmaterialized after loading (NeoBERT produced NaN).
    # Recompute from the model's own function and record what was found.
    if hasattr(enc, "freqs_cis"):
        mod = sys.modules[type(enc).__module__]
        c = enc.config
        fresh = mod.precompute_freqs_cis(c.hidden_size // c.num_attention_heads, c.max_length)
        old = enc.freqs_cis
        load_info["freqs_cis_recomputed"] = {"loaded_had_nonfinite": bool(not torch.isfinite(torch.view_as_real(old)).all()),
                                             "max_abs_diff": float((old.cpu() - fresh).abs().max()) if torch.isfinite(torch.view_as_real(old)).all() else None}
        enc.freqs_cis = fresh
    if cfg["grad_checkpointing"]:
        try:
            enc.gradient_checkpointing_enable(); load_info["grad_checkpointing"] = "transformers"
        except (ValueError, AttributeError):
            from torch.distributed.algorithms._checkpoint.checkpoint_wrapper import apply_activation_checkpointing
            layers = getattr(enc, "transformer_encoder", None) or getattr(enc, "layers", None)
            kinds = {type(l) for l in layers}
            apply_activation_checkpointing(enc, check_fn=lambda m: type(m) in kinds)
            load_info["grad_checkpointing"] = "torch wrapper on %s" % sorted(k.__name__ for k in kinds)
    model = Heads(enc, hidden, cfg["pooling"], cfg["head_dropout"], cfg["pre_head"], cfg["vector_head_k"], cfg["vector_head_hidden"])
    if cfg["pre_head"] == "modernbert":
        wf = [f for f in os.listdir(cfg["model_path"]) if f.endswith((".safetensors", ".bin"))][0]
        wp = os.path.join(cfg["model_path"], wf)
        if wf.endswith(".safetensors"):
            from safetensors.torch import load_file
            sd = load_file(wp)
        else:
            sd = torch.load(wp, map_location="cpu", weights_only=True)
        got = {k: sd[k] for k in ("head.dense.weight", "head.norm.weight") if k in sd}
        model.pre.dense.weight.data.copy_(got["head.dense.weight"]); model.pre.norm.weight.data.copy_(got["head.norm.weight"])
        load_info["pre_head_loaded_from_checkpoint"] = sorted(got)
    return tok, model, load_info


def param_groups(model, cfg):
    enc_named = list(model.encoder.named_parameters())
    n_layers = getattr(model.encoder.config, "num_hidden_layers", 1)
    merged = {}  # one optimizer group per distinct (learning rate, weight decay, head) setting

    def add(p, lr, wd, head):
        k = (lr, wd, head)
        if k not in merged:
            merged[k] = {"params": [], "lr": lr, "weight_decay": wd, "head": head}
        merged[k]["params"].append(p)
    for n, p in enc_named:
        depth = n_layers
        for tokn in n.split("."):
            if tokn.isdigit():
                depth = int(tokn); break
        if "embed" in n:
            depth = 0
        scale = cfg["layer_lr_decay"] ** (n_layers - depth)
        wd = 0.0 if (p.ndim == 1 or "norm" in n.lower() or n.endswith("bias")) else cfg["weight_decay"]
        add(p, cfg["lr"] * scale, wd, False)
    hlr = cfg["head_lr"] if cfg["head_lr"] is not None else cfg["lr"]
    for mod in (model.pre, model.heads) + ((model.vhead,) if model.vhead is not None else ()):
        for n, p in mod.named_parameters():
            wd = 0.0 if (p.ndim == 1 or "norm" in n.lower() or n.endswith("bias")) else cfg["weight_decay"]
            add(p, hlr, wd, True)
    return list(merged.values())


def shard(model):
    """FSDP2 across ranks: each encoder block sharded, then the whole model; bf16 compute,
    fp32 gradient reduction (averaged across ranks)."""
    from torch.distributed.fsdp import fully_shard, MixedPrecisionPolicy
    mp = MixedPrecisionPolicy(param_dtype=torch.bfloat16, reduce_dtype=torch.float32)
    layers = None
    for attr in ("layers", "transformer_encoder"):
        layers = getattr(model.encoder, attr, None) or layers
    if layers is None and hasattr(model.encoder, "encoder"):
        layers = getattr(model.encoder.encoder, "layer", None)
    for blk in (layers or []):
        fully_shard(blk, mp_policy=mp)
    fully_shard(model, mp_policy=mp)
    return model


# ---------------------------------------------------------------- evaluation
ALL_VECTORS = None


def vector_table():
    global ALL_VECTORS
    if ALL_VECTORS is None:
        import itertools
        combos = list(itertools.product(*[range(len(VALUES[m])) for m in METRICS]))
        vecs = ["/".join("%s:%s" % (m, VALUES[m][c]) for m, c in zip(METRICS, cb)) for cb in combos]
        scores = np.array([cvss31.base_score("CVSS:3.1/" + v) for v in vecs])
        ALL_VECTORS = (np.array(combos), vecs, scores, np.array([cvss31.severity(s) for s in scores]))
    return ALL_VECTORS


@torch.no_grad()
def predict(model, rows, cfg, pad_id, device, bs=None, precision="bf16", pooled=None):
    """precision "bf16": autocast as in training (checkpoint selection only).
    precision "fp32": no autocast, TF32 off -- the reported scoring path."""
    fp32 = precision == "fp32"
    saved = (torch.backends.cuda.matmul.allow_tf32, torch.backends.cudnn.allow_tf32)
    if fp32:
        torch.backends.cuda.matmul.allow_tf32 = False; torch.backends.cudnn.allow_tf32 = False
    try:
        return _predict(model, rows, cfg, pad_id, device, bs, use_bf16=cfg["bf16"] and not fp32, pooled=pooled)
    finally:
        torch.backends.cuda.matmul.allow_tf32, torch.backends.cudnn.allow_tf32 = saved


def _predict(model, rows, cfg, pad_id, device, bs, use_bf16, pooled=None):
    model.eval()
    n = len(rows)
    probs = [np.zeros((n, len(VALUES[m])), np.float32) for m in METRICS]
    logits_all = [np.zeros((n, len(VALUES[m])), np.float32) for m in METRICS]
    vk = cfg.get("vector_head_k") or 0
    if vk:  # [8] candidate vector indices (exact in float32), [9] vector-head scores
        logits_all += [np.zeros((n, vk), np.float32), np.zeros((n, vk), np.float32)]
    it = Batches(rows, bs or cfg["eval_batch_size"], pad_id, False, 0, max_tokens=cfg["eval_max_tokens"])
    # progress: rows and tokens scored, rate, ETA -- at most every 30 s, from every rank (rank 0 goes to console.log)
    tag = "[rank %s] scoring %d rows (%s)" % (os.environ.get("RANK", "0"), n, "bf16" if use_bf16 else "fp32")
    tok_total = sum(len(r["ids"]) for r in rows); tok_done = done = 0; t0 = t_last = time.time()
    print("[%s] %s, %d tokens" % (utc(), tag, tok_total), flush=True)
    for ids, mask, y, b in it:
        with torch.autocast("cuda", dtype=torch.bfloat16, enabled=use_bf16):
            if pooled is None:
                out = model(ids.to(device), mask.to(device))
            else:  # also keep the vector the heads see (fp16), for post-hoc analysis
                out, pv = model(ids.to(device), mask.to(device), return_pooled=True)
                if "arr" not in pooled:
                    pooled["arr"] = np.zeros((n, pv.shape[1]), np.float16)
                pooled["arr"][b] = pv.float().cpu().numpy().astype(np.float16)
        if vk:
            cand, vsc, _ = out[len(METRICS)]; out = out[:len(METRICS)]
            logits_all[len(METRICS)][b] = cand.float().cpu().numpy(); logits_all[len(METRICS) + 1][b] = vsc.float().cpu().numpy()
        for i, o in enumerate(out):
            logits_all[i][b] = o.float().cpu().numpy(); probs[i][b] = F.softmax(o.float(), -1).cpu().numpy()
        done += len(b); tok_done += int(mask.sum())
        if time.time() - t_last >= 30:
            t_last = time.time(); rate = tok_done / (t_last - t0)
            print("[%s] %s: %d/%d rows, %.1fM/%.1fM tokens, %.0f tok/s, ETA %.0f min" % (
                utc(), tag, done, n, tok_done / 1e6, tok_total / 1e6, rate, (tok_total - tok_done) / max(rate, 1) / 60), flush=True)
    print("[%s] %s: done in %.0fs" % (utc(), tag, time.time() - t0), flush=True)
    model.train()
    return probs, logits_all


def derive(rows, probs):
    combos, vecs, scores, sev = vector_table()
    out, correct = [], 0
    sev_names = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    onehot = np.stack([(sev == s).astype(np.float64) for s in sev_names], 1)  # 2592 x 5
    CH = 2000
    for c0 in range(0, len(rows), CH):  # joint log-probabilities over all 2,592 vectors, one chunk at a time
        logp = sum(np.log(np.clip(probs[i][c0:c0 + CH][:, combos[:, i]], 1e-12, 1)) for i in range(len(METRICS)))
        part = np.argpartition(-logp, 5, axis=1)[:, :5]
        order = np.argsort(-np.take_along_axis(logp, part, 1), axis=1, kind="stable")
        top5 = np.take_along_axis(part, order, 1)
        p = np.exp(logp)
        smass = p @ onehot
        ptop = np.take_along_axis(p, top5, 1)
        for k in range(logp.shape[0]):
            n = c0 + k; r = rows[n]; top = top5[k]
            pred = vecs[top[0]]; gold = cvss31.canon(r["vector"]) if r.get("vector") else None
            correct += gold is not None and pred == gold
            out.append({"id": r["id"], "published": r["published"][:10], "gold": gold, "pred": pred,
                        "pred_prob": float(ptop[k, 0]), "top5": [[vecs[t], float(v)] for t, v in zip(top, ptop[k])],
                        "pred_score": float(scores[top[0]]),
                        "full_len": r.get("full_len"), "truncated": bool(r.get("full_len") is not None and r["full_len"] > len(r.get("ids") or [])),
                        "severity_mass": {s: float(smass[k, j]) for j, s in enumerate(sev_names)},
                        "metric_probs": {m: [float(x) for x in probs[i][n]] for i, m in enumerate(METRICS)}})
    return out, correct / max(len(rows), 1)


def quick_metrics(rows, probs, preds):
    keep = [i for i, r in enumerate(rows) if r["y"][0] >= 0]  # labeled rows only
    if not keep:
        return {"n": len(rows), "labeled": 0}
    if len(keep) < len(rows):
        return {**quick_metrics([rows[i] for i in keep], [p[keep] for p in probs], [preds[i] for i in keep]), "n_scored": len(rows)}
    y = np.array([r["y"] for r in rows])
    per = {m: float((probs[i].argmax(1) == y[:, i]).mean()) for i, m in enumerate(METRICS)}
    vh = {}
    if preds and "vh_pred" in preds[0]:
        vh = {"vh_exact_vector_acc": float(np.mean([p["vh_pred"] == p["gold"] for p in preds])),
              "vh_gold_in_candidates": float(np.mean([p["vh_gold_in_cand"] for p in preds]))}
    return {"n": len(rows), "exact_vector_acc": float(np.mean([p["pred"] == p["gold"] for p in preds])), **vh,
            "per_metric_acc": per,
            "severity_acc": float(np.mean([cvss31.severity(p["pred_score"]) == cvss31.severity(cvss31.base_score("CVSS:3.1/" + p["gold"])) for p in preds]))}


def add_vh(preds, logits):
    """Vector-head pick per CVE: vh_pred, vh_prob (softmax over its K candidates), vh_top5."""
    if len(logits) <= len(METRICS):
        return
    _, vecs, _, _ = vector_table()
    cand = logits[len(METRICS)].astype(np.int64); s = logits[len(METRICS) + 1].astype(np.float64)
    pr = np.exp(s - s.max(1, keepdims=True)); pr /= pr.sum(1, keepdims=True)
    order = np.argsort(-pr, 1, kind="stable")[:, :5]
    for k, p in enumerate(preds):
        o = order[k]
        p["vh_pred"] = vecs[cand[k, o[0]]]; p["vh_prob"] = float(pr[k, o[0]])
        p["vh_top5"] = [[vecs[cand[k, j]], float(pr[k, j])] for j in o]
        p["vh_gold_in_cand"] = bool(any(vecs[j] == p["gold"] for j in cand[k]))


def save_preds(d, name, rows, probs, logits):
    preds, _ = derive(rows, probs)
    add_vh(preds, logits)
    extra = {"vh_cand": logits[len(METRICS)].astype(np.int16), "vh_score": logits[len(METRICS) + 1]} if len(logits) > len(METRICS) else {}
    np.savez_compressed(os.path.join(d, name + "_probs.npz"), ids=np.array([r["id"] for r in rows]),
                        **{"prob_" + m: probs[i] for i, m in enumerate(METRICS)},
                        **{"logit_" + m: logits[i] for i, m in enumerate(METRICS)}, **extra)
    with gzip.open(os.path.join(d, name + "_preds.jsonl.gz"), "wt", encoding="utf-8") as f:
        for p in preds:
            f.write(json.dumps(p) + "\n")
    return preds


def pull_prometheus(base, start, end, d):
    """Save GPU and node series for the run window (Prometheus keeps only 30 days)."""
    import urllib.parse, urllib.request
    out = {}
    for name, q in (("gpu", '{__name__=~"nvidia_smi_.*",instance=~"localhost.*"}'),
                    ("node_cpu_mem", '{__name__=~"node_(load1|memory_MemAvailable_bytes|hwmon_temp_celsius)",instance=~"localhost.*"}')):
        url = base + "/api/v1/query_range?" + urllib.parse.urlencode({"query": q, "start": start, "end": end, "step": "15s"})
        try:
            body = urllib.request.urlopen(url, timeout=60).read()
            with gzip.open(os.path.join(d, "prometheus_%s.json.gz" % name), "wb") as f:
                f.write(body)
            out[name] = {"series": len(json.loads(body)["data"]["result"])}
        except Exception as e:  # noqa: BLE001
            out[name] = {"error": repr(e)}
    return out


# ---------------------------------------------------------------- main
def main():
    rank, world, local = dist_info()
    cfg_path = sys.argv[1]; resume = "--resume" in sys.argv
    score_only = os.path.abspath(sys.argv[sys.argv.index("--score-only") + 1]) if "--score-only" in sys.argv else None
    user = resolve_paths(json.load(open(cfg_path, encoding="utf-8")))
    unknown = set(user) - set(DEFAULTS)
    if unknown:
        raise SystemExit("unknown config keys: %s" % sorted(unknown))
    cfg = {**DEFAULTS, **user}
    out = cfg["out_dir"]; os.makedirs(os.path.join(out, "evals"), exist_ok=True)
    if rank == 0:
        log_h = open(os.path.join(out, "console.log"), "a", encoding="utf-8")
        sys.stdout = Tee(sys.__stdout__, log_h); sys.stderr = Tee(sys.__stderr__, log_h)
    signal.signal(signal.SIGINT, lambda *a: STOP.__setitem__("flag", True))
    signal.signal(signal.SIGTERM, lambda *a: STOP.__setitem__("flag", True))
    use_cuda = torch.cuda.is_available(); dev_type = "cuda" if use_cuda else "cpu"  # CPU only for tests
    ddp = world > 1 and not cfg["fsdp"]  # two processes without FSDP: DDP, one model, gradients averaged across ranks
    if world > 1:
        torch.distributed.init_process_group("nccl" if use_cuda else "gloo", timeout=datetime.timedelta(minutes=60))
    if use_cuda:
        torch.cuda.set_device(local)
    device = torch.device("cuda", local) if use_cuda else torch.device("cpu")
    seed_all(cfg["seed"])
    t_start = time.time(); start_utc = utc()
    print("[%s] run start rank=%d world=%d out=%s" % (start_utc, rank, world, out))

    tok, model, load_info = build(cfg)
    if cfg.get("init_weights") and not resume:
        from safetensors.torch import load_file as _load_init
        model.load_state_dict(_load_init(cfg["init_weights"]), strict=True)
        load_info["init_weights"] = {"path": cfg["init_weights"], "sha256": sha_file(cfg["init_weights"])}
        print("[%s] initialized from %s (sha256 %s)" % (utc(), cfg["init_weights"], load_info["init_weights"]["sha256"][:12]), flush=True)
    rows = load_rows(cfg); cv_rows = rows.pop("_cv", None)
    table, tok_cache_path, tok_cache_hit = full_token_ids(tok, cfg)
    if cfg.get("cna_input"):
        table, n_cna = add_cna_line(table, cfg, tok); print("cves with a CNA line:", n_cna, flush=True)
    if cfg.get("meta_input"):
        table, n_meta = add_meta_line(table, cfg, tok); print("cves with a metadata line:", n_meta, flush=True)
    if cfg["sections"]:
        table, n_with_sections = add_sections(table, cfg, tok); print("cves with sections appended:", n_with_sections, flush=True)
    trunc = {k: tokenize(table, v, cfg["max_len"]) for k, v in rows.items() if v}
    del table
    print("tokens: cache %s (%s)" % ("hit" if tok_cache_hit else "built", tok_cache_path))
    pad_id = tok.pad_token_id if tok.pad_token_id is not None else 0

    if rank == 0 and not resume:
        code = {os.path.relpath(os.path.join(dp, f), REPO): sha_file(os.path.join(dp, f))
                for dp, _, fs in os.walk(REPO) for f in fs
                if f.endswith(".py") and "__pycache__" not in dp and "/data/" not in dp and "runs" not in dp}
        mfiles = {f: sha_file(os.path.join(cfg["model_path"], f)) for f in sorted(os.listdir(cfg["model_path"]))
                  if os.path.isfile(os.path.join(cfg["model_path"], f))}
        manifest = {"start_utc": start_utc, "resolved_config": cfg, "config_file_sha256": sha_file(cfg_path),
                    "git_commit": cfg["git_commit"], "code_sha256": code,
                    "score_only_weights": {"path": score_only, "sha256": sha_file(score_only)} if score_only else None,
                    "inputs": {"labels_sha256": sha_files(cfg["labels"]), "split_sha256": sha_file(cfg["split"])},
                    "model": {"name": cfg["model_name"], "path": cfg["model_path"], "files_sha256": mfiles,
                              "load_info": load_info,
                              "encoder_params": sum(p.numel() for p in model.encoder.parameters()),
                              "head_params": sum(p.numel() for p in model.heads.parameters())},
                    "seeds": {"python_numpy_torch_cuda": cfg["seed"], "data_order_base": cfg["seed"]},
                    "environment": {"python": sys.version, "platform": platform.platform(),
                                    "torch": torch.__version__, "cuda": torch.version.cuda,
                                    "cudnn": torch.backends.cudnn.version(),
                                    "transformers": __import__("transformers").__version__,
                                    "image_digest": cfg["image_digest"], "world_size": world,
                                    "gpus": [torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())],
                                    "nvidia_smi": run_cmd("nvidia-smi --query-gpu=name,uuid,driver_version,pci.bus_id,power.limit --format=csv,noheader"),
                                    "pip_freeze": run_cmd("pip freeze").splitlines(),
                                    "env": {k: v for k, v in os.environ.items() if k.startswith(("NCCL", "CUDA", "TORCH", "PYTORCH", "HF_", "PYTHONPATH", "OMP"))},
                                    "deterministic_algorithms": torch.are_deterministic_algorithms_enabled(),
                                    "cudnn_benchmark": torch.backends.cudnn.benchmark}}
        json.dump(manifest, open(os.path.join(out, "manifest.json"), "w", encoding="utf-8"), indent=1)
        if cv_rows is not None:
            with gzip.open(os.path.join(out, "cv_assignment.jsonl.gz"), "wt", encoding="utf-8") as f:
                for c, fo, g in cv_rows:
                    f.write(json.dumps({"id": c, "fold": fo, "group": g}) + "\n")
        acc = accounting(rows, cfg["max_len"])
        json.dump(acc, open(os.path.join(out, "data_accounting.json"), "w", encoding="utf-8"), indent=1)
        print("data: " + json.dumps({k: v["n"] for k, v in acc.items()}) + " truncated: " + json.dumps(trunc))
        print("load_info: " + json.dumps(load_info)[:1000])

    model.to(device)
    if cfg["fsdp"] and world > 1:
        shard(model)
    core = model  # the unwrapped model: parameter groups, state dicts, scoring
    if ddp:  # DDP all-reduce writes the mean of gradients across ranks (PyTorch DDP notes): same scaling as the FSDP path
        model = torch.nn.parallel.DistributedDataParallel(core, device_ids=[local] if use_cuda else None)
    groups = param_groups(core, cfg)
    for g in groups:
        g["initial_lr"] = g["lr"]
    opt = torch.optim.AdamW(groups, betas=tuple(cfg["betas"]), eps=cfg["eps"], fused=use_cuda)

    tb = Batches(rows["train"], cfg["batch_size"], pad_id, True, cfg["seed"], rank, world, max_tokens=cfg["max_tokens_per_batch"])
    steps_per_epoch = len(tb)
    total = cfg["max_steps"] or steps_per_epoch * cfg["epochs"]
    warm = int(total * cfg["warmup_frac"])

    def lr_factor(s):
        if s < warm:
            return (s + 1) / max(warm, 1)
        f = (s - warm) / max(total - warm, 1)
        return max(0.0, 1 - f) if cfg["schedule"] == "linear" else 0.5 * (1 + math.cos(math.pi * f))

    cw = None
    if cfg["class_weighting"] == "inverse_sqrt":
        y = np.array([r["y"] for r in rows["train"]])
        cw = []
        for i, m in enumerate(METRICS):
            c = np.bincount(y[:, i], minlength=len(VALUES[m])).astype(float)
            w = 1 / np.sqrt(np.maximum(c, 1)); w = w / (w * c).sum() * c.sum()
            cw.append(torch.tensor(w, dtype=torch.float32, device=device))

    step, epoch, skip_batches = 0, 0, 0
    last = os.path.join(out, "ckpt_last")
    if resume and os.path.exists(os.path.join(last, "state.pt")):
        st = torch.load(os.path.join(last, "state.pt"), map_location="cpu", weights_only=False)
        core.load_state_dict(st["model"]); opt.load_state_dict(st["opt"])
        step, epoch, skip_batches = st["step"], st["epoch"], st["batch_in_epoch"]
        random.setstate(st["rng_py"]); np.random.set_state(st["rng_np"]); torch.set_rng_state(st["rng_torch"])
        if use_cuda and st.get("rng_cuda") is not None:
            torch.cuda.set_rng_state(st["rng_cuda"])
        print("[%s] resumed at step %d epoch %d batch %d" % (utc(), step, epoch, skip_batches))

    def save_state(batch_in_epoch):
        if world > 1 and not ddp:
            return  # FSDP runs write no resume state (two-card FSDP trials cannot resume; see run_queue.py)
        if rank != 0:
            return  # DDP: weights and optimizer state are identical on every rank; rank 0 saves the unwrapped model
        os.makedirs(last, exist_ok=True)
        torch.save({"model": core.state_dict(), "opt": opt.state_dict(), "step": step, "epoch": epoch,
                    "batch_in_epoch": batch_in_epoch, "rng_py": random.getstate(), "rng_np": np.random.get_state(),
                    "rng_torch": torch.get_rng_state(), "rng_cuda": torch.cuda.get_rng_state() if use_cuda else None},
                   os.path.join(last, "state.pt.part"))
        os.replace(os.path.join(last, "state.pt.part"), os.path.join(last, "state.pt"))

    def full_state_dict():
        if world > 1 and not ddp:
            from torch.distributed.checkpoint.state_dict import get_model_state_dict, StateDictOptions
            return get_model_state_dict(model, options=StateDictOptions(full_state_dict=True, cpu_offload=True))
        return {k: v.detach().cpu() for k, v in core.state_dict().items()}

    DIST = {"on": ddp}  # distributed scoring: DDP only (every rank holds the whole model); off for FSDP and one process

    def dist_predict(emodel, rs, pooled_path=None, **kw):
        """Score rs split across ranks and gather to rank 0 in the original order (rank 0 gets probs, logits; others
        get None, None). Rank r takes rs[r::world] with no padding: DistributedSampler pads by repeating rows, which
        would double-count them in metrics. Uneven shares are fine: inference on the unwrapped model has no collectives."""
        pd = {} if (pooled_path and cfg["save_pooled"]) else None
        mine = rs if not DIST["on"] else rs[rank::world]
        pr, lg = predict(emodel, mine, cfg, pad_id, device, pooled=pd, **kw)
        if pd is not None and "arr" in pd:  # each rank writes its own share with its CVE ids: no gather
            os.makedirs(os.path.dirname(pooled_path), exist_ok=True)
            np.savez("%s_rank%d.npz" % (pooled_path, rank), ids=np.array([r["id"] for r in mine]), pooled=pd["arr"])
        if not DIST["on"]:
            return pr, lg
        parts = [None] * world if rank == 0 else None
        torch.distributed.gather_object((pr, lg), parts, dst=0)
        if rank != 0:
            return None, None
        n = len(rs)
        probs = [np.zeros((n, len(VALUES[m])), np.float32) for m in METRICS]
        logits = [np.zeros((n,) + parts[0][1][i].shape[1:], np.float32) for i in range(len(parts[0][1]))]  # 8, or 10 with the vector head
        for r, (p_r, l_r) in enumerate(parts):
            for i in range(len(METRICS)):
                probs[i][r::world] = p_r[i]
            for i in range(len(l_r)):
                logits[i][r::world] = l_r[i]
        return probs, logits

    best = {"step": None, "acc": None, "tag": None}
    eval_copy = {"model": None}
    if resume and os.path.isdir(os.path.join(out, "evals")):  # restore best-so-far from written evals
        for t in sorted(os.listdir(os.path.join(out, "evals"))):
            mp = os.path.join(out, "evals", t, "metrics.json")
            if os.path.exists(mp):
                r0 = json.load(open(mp, encoding="utf-8"))
                if best["step"] is None or r0["val"]["exact_vector_acc"] > best["acc"]:
                    best.update(step=r0["step"], acc=r0["val"]["exact_vector_acc"], tag=t, precision=r0.get("precision", "bf16"))

    def evaluate_fsdp(tag):  # FSDP: unchanged, scored on rank 0 from an unsharded copy
        if world > 1:
            sd = full_state_dict()
        if rank != 0:
            if world > 1:
                torch.distributed.barrier()
            return None
        d = os.path.join(out, "evals", tag); os.makedirs(d, exist_ok=True)
        t0 = time.time()
        res = {"step": step, "epoch": epoch, "utc": utc()}
        emodel = model
        if world > 1:  # evaluate an unsharded copy on rank 0: built once, kept in system memory between evals
            if eval_copy["model"] is None:
                eval_copy["model"] = build(cfg)[1]
            emodel = eval_copy["model"]; emodel.load_state_dict(sd); emodel.to(device)
        for name in ("val", "ctivsp"):
            if rows[name]:
                pr, lg = predict(emodel, rows[name], cfg, pad_id, device)
                preds = save_preds(d, name, rows[name], pr, lg)
                res[name] = quick_metrics(rows[name], pr, preds)
        res["eval_seconds"] = round(time.time() - t0, 1)
        is_best = best["step"] is None or res["val"]["exact_vector_acc"] > best["acc"]
        res["is_best_so_far"] = is_best
        if cfg["save_weights_every_eval"] and (cfg["keep_weights"] == "all" or is_best):
            from safetensors.torch import save_file
            sd0 = sd if world > 1 else full_state_dict()
            p = os.path.join(d, "weights.safetensors")
            save_file({k: v.contiguous() for k, v in sd0.items()}, p)
            res["weights_sha256"] = sha_file(p)
            if cfg["keep_weights"] == "best" and best["step"] is not None:
                old = os.path.join(out, "evals", "step_%07d" % best["step"], "weights.safetensors")
                if os.path.exists(old):
                    os.remove(old)
        if is_best:
            best.update(step=step, acc=res["val"]["exact_vector_acc"], tag=tag)
        json.dump(res, open(os.path.join(d, "metrics.json"), "w", encoding="utf-8"), indent=1)
        print("[%s] eval %s: val exact=%.4f ctivsp exact=%s (%.0fs)" % (
            utc(), tag, res["val"]["exact_vector_acc"],
            ("%.4f" % res["ctivsp"]["exact_vector_acc"]) if "ctivsp" in res else "-", res["eval_seconds"]))
        if world > 1:
            emodel.to("cpu"); del emodel; torch.cuda.empty_cache(); torch.distributed.barrier()
        return res

    def evaluate(tag, precision="bf16"):
        if world > 1 and not ddp:
            return evaluate_fsdp(tag)
        # one process or DDP: every rank scores its share of the rows, rank 0 writes
        d = os.path.join(out, "evals", tag)
        t0 = time.time()
        res = {"step": step, "epoch": epoch, "utc": utc(), "precision": precision}
        for name in ("val", "ctivsp"):
            if rows[name]:
                pr, lg = dist_predict(core, rows[name], precision=precision, pooled_path=os.path.join(d, "pooled_" + name))
                if rank == 0:
                    os.makedirs(d, exist_ok=True)
                    preds = save_preds(d, name, rows[name], pr, lg)
                    res[name] = quick_metrics(rows[name], pr, preds)
        if rank == 0:
            res["eval_seconds"] = round(time.time() - t0, 1)
            is_best = best["step"] is None or res["val"]["exact_vector_acc"] > best["acc"]
            res["is_best_so_far"] = is_best
            if cfg["save_weights_every_eval"] and (cfg["keep_weights"] == "all" or is_best):
                from safetensors.torch import save_file
                p = os.path.join(d, "weights.safetensors")
                save_file({k: v.contiguous() for k, v in full_state_dict().items()}, p)
                res["weights_sha256"] = sha_file(p)
                if cfg["keep_weights"] == "best" and best["step"] is not None:
                    old = os.path.join(out, "evals", "step_%07d" % best["step"], "weights.safetensors")
                    if os.path.exists(old):
                        os.remove(old)
            if is_best:
                best.update(step=step, acc=res["val"]["exact_vector_acc"], tag=tag, precision=precision)
            json.dump(res, open(os.path.join(d, "metrics.json"), "w", encoding="utf-8"), indent=1)
            print("[%s] eval %s (%s): val exact=%.4f ctivsp exact=%s (%.0fs)" % (
                utc(), tag, precision, res["val"]["exact_vector_acc"],
                ("%.4f" % res["ctivsp"]["exact_vector_acc"]) if "ctivsp" in res else "-", res["eval_seconds"]))
        if DIST["on"]:  # every rank needs the kept checkpoint's tag; weights are on disk before anyone reads them
            box = [dict(best)]; torch.distributed.broadcast_object_list(box, src=0); best.update(box[0])
            torch.distributed.barrier()
        return res if rank == 0 else None

    if score_only:  # no training: the given weights are the kept checkpoint; post-training scores them
        best.update(step=None, acc=None, tag="score_only", precision="none")
    tlog = open(os.path.join(out, "train_log.jsonl"), "a", encoding="utf-8") if rank == 0 and not score_only else None
    # per-CVE training log: one row per training CVE per update, each rank writes the CVEs it processed
    cve_buf = [] if cfg["log_per_cve"] and not score_only else None
    cve_fh = None
    if cve_buf is not None:
        os.makedirs(os.path.join(out, "cve_log"), exist_ok=True)
        cve_fh = open(os.path.join(out, "cve_log", "rank%d.jsonl" % rank), "a", encoding="utf-8")

    def flush_cves():
        if cve_buf:
            cve_fh.write("\n".join(cve_buf) + "\n"); cve_fh.flush(); cve_buf.clear()
    model.train()
    nonfinite = 0
    interrupted = False
    HEAD_NAMES = list(METRICS) + (["VEC"] if cfg["vector_head_k"] else [])
    try:
        while not score_only and step < total and not interrupted:
            tb.epoch = epoch
            t_data = time.time(); tokens = 0; examples = 0; t_step = time.time(); win_steps = 0
            denom = cfg["batch_size"] / world  # FSDP and DDP average across ranks -> sum over the global batch / batch_size
            for bi, update in enumerate(tb):
                if bi < skip_batches:
                    continue
                wait = time.time() - t_data
                head_sum = [0.0] * len(HEAD_NAMES); n_real = 0
                for mi, ((ids, mask, y, bidx), w) in enumerate(update):
                    last_mb = mi == len(update) - 1
                    if world > 1 and hasattr(model, "set_requires_gradient_sync"):
                        model.set_requires_gradient_sync(last_mb)
                    ids, mask, y = ids.to(device, non_blocking=True), mask.to(device), y.to(device)
                    # DDP: all but the last micro-batch run forward AND backward inside no_sync (PyTorch DDP docs:
                    # the forward pass must be inside the context); every rank runs the same count (zero-weight padding)
                    with (model.no_sync() if ddp and not last_mb else contextlib.nullcontext()):
                        with torch.autocast(dev_type, dtype=torch.bfloat16, enabled=cfg["bf16"]):
                            out_l = model(ids, mask, y=y if cfg["vector_head_k"] else None)
                        vh_out = out_l[len(METRICS)] if cfg["vector_head_k"] else None; out_l = out_l[:len(METRICS)]
                        per = [F.cross_entropy(o.float(), y[:, i], weight=cw[i] if cw else None, reduction="none",
                                               label_smoothing=cfg["label_smoothing"]) for i, o in enumerate(out_l)]
                        if vh_out is not None:  # whole-vector loss, one more per-CVE term (logged as "VEC")
                            per.append(cfg["vector_head_weight"] * F.cross_entropy(vh_out[1].float(), vh_out[2], reduction="none"))
                        losses = [x.sum() for x in per]  # identical to reduction="sum"; per-CVE values kept for the log
                        if cfg.get("recency_half_life"):  # per-CVE loss weights (load_rows); logged losses stay unweighted
                            cw_r = torch.tensor([rows["train"][j]["w"] for j in bidx], dtype=torch.float32, device=device)
                            loss = w * sum((x * cw_r).sum() for x in per) / denom
                        else:
                            loss = w * sum(losses) / denom
                        if not torch.isfinite(loss):
                            nonfinite += 1
                        loss.backward()
                    if w:
                        for i, l in enumerate(losses):
                            head_sum[i] += float(l)
                        n_real += int(ids.shape[0]); tokens += int(mask.sum()); examples += int(ids.shape[0])
                        if cve_buf is not None:
                            with torch.no_grad():
                                lc = torch.stack(per, 1).float().cpu().numpy()
                                pg = torch.stack([F.softmax(o.float(), -1).gather(1, y[:, i:i + 1]).squeeze(1)
                                                  for i, o in enumerate(out_l)], 1).cpu().numpy()
                            for k, j in enumerate(bidx):
                                cve_buf.append(json.dumps({"step": step + 1, "epoch": epoch, "id": rows["train"][j]["id"],
                                                           "loss": [round(float(v), 5) for v in lc[k]],
                                                           "p_gold": [round(float(v), 5) for v in pg[k]]}))
                losses = [h / max(n_real, 1) for h in head_sum]  # per-CVE mean on this rank, for logging
                gn = torch.nn.utils.clip_grad_norm_(model.parameters(), cfg["max_grad_norm"])
                f = lr_factor(step)
                for g in opt.param_groups:
                    g["lr"] = g["initial_lr"] * f
                opt.step(); opt.zero_grad(set_to_none=True); step += 1; win_steps += 1
                if step % cfg["log_every"] == 0:
                    flush_cves()
                    n_all = n_real
                    if world > 1:  # logged loss covers the whole update (both ranks), not rank 0's share
                        t = torch.tensor(head_sum + [n_real], dtype=torch.float64, device=device); torch.distributed.all_reduce(t)
                        n_all = int(t[-1].item()); losses = [float(x) / max(n_all, 1) for x in t[:-1].tolist()]
                if rank == 0 and step % cfg["log_every"] == 0:
                    # the throughput window excludes scoring pauses: it restarts after every evaluation
                    dt = time.time() - t_step
                    rec = {"utc": utc(), "step": step, "epoch": epoch, "loss": float(sum(losses)),
                           "loss_per_head": {m: float(l) for m, l in zip(HEAD_NAMES, losses)},
                           "lr_encoder_max": max(g["lr"] for g in opt.param_groups if not g.get("head")),
                           "lr_head": next(g["lr"] for g in opt.param_groups if g.get("head")),
                           "grad_norm": float(gn), "step_seconds": dt / max(win_steps, 1), "window_updates": win_steps,
                           "micro_batches_last_update": len(update), "cves_last_update_this_rank": n_real,
                           "cves_last_update_all_ranks": n_all,
                           "data_wait_seconds": wait, "tokens_per_second": tokens * world / dt,
                           "examples_per_second": examples * world / dt,
                           "max_mem_alloc_gib": torch.cuda.max_memory_allocated(device) / 2**30 if use_cuda else 0.0,
                           "max_mem_reserved_gib": torch.cuda.max_memory_reserved(device) / 2**30 if use_cuda else 0.0,
                           "nonfinite_losses": nonfinite}
                    tlog.write(json.dumps(rec) + "\n"); tlog.flush()
                    print("step %d/%d loss %.4f gn %.2f %.0f tok/s mem %.1fGiB" % (
                        step, total, rec["loss"], rec["grad_norm"], rec["tokens_per_second"], rec["max_mem_alloc_gib"]))
                    t_step = time.time(); tokens = 0; examples = 0; win_steps = 0
                if step % cfg["eval_every"] == 0 or step == total:
                    flush_cves()
                    # the only eval of the run (eval_every >= total) selects nothing: score it in fp32 directly
                    only = step == total and cfg["eval_every"] >= total and cfg["fp32_rescore"]
                    evaluate("step_%07d" % step, "fp32" if only else "bf16")
                    save_state(bi + 1)
                    t_step = time.time(); tokens = 0; examples = 0; win_steps = 0
                stop = torch.tensor([1 if STOP["flag"] else 0], device=device)
                if world > 1:
                    torch.distributed.all_reduce(stop)
                if stop.item():
                    flush_cves(); save_state(bi + 1); interrupted = True
                    print("[%s] interrupted at step %d; state saved" % (utc(), step)); break
                if step >= total:
                    break
                t_data = time.time()
            else:
                epoch += 1; skip_batches = 0
                continue
            if not interrupted and step < total:
                epoch += 1; skip_batches = 0
        flush_cves()
        if cve_fh:
            cve_fh.close()
        if interrupted:
            return 130
        # ------------------------------------------------ end of training
        fin = os.path.join(out, "final"); os.makedirs(fin, exist_ok=True)
        summary = {"end_utc": utc(), "wall_seconds": round(time.time() - t_start, 1), "steps": step,
                   "best_eval_bf16": {"step": best["step"], "tag": best["tag"], "val_exact_vector_acc": best["acc"],
                                      "precision": best.get("precision", "bf16")},  # key kept for analysis/metrics.py
                   "nonfinite_losses": nonfinite}
        timing = {}; summary["post_training_timing"] = timing

        def write_summary():  # after every step, so stopping early loses nothing already done
            if rank == 0:
                json.dump(summary, open(os.path.join(fin, "summary.json.part"), "w", encoding="utf-8"), indent=1)
                os.replace(os.path.join(fin, "summary.json.part"), os.path.join(fin, "summary.json"))
        # Post-training runs on the kept (best) checkpoint in full precision. DDP / one process: every rank scores its
        # share (dist_predict). FSDP: unchanged -- the group is torn down and rank 0 scores alone.
        del opt
        if use_cuda:
            torch.cuda.empty_cache()
        if world > 1 and not ddp:
            torch.distributed.barrier(); torch.distributed.destroy_process_group()
            if rank != 0:
                return 0
        from safetensors.torch import load_file
        wpath = score_only or os.path.join(out, "evals", best["tag"], "weights.safetensors")
        del model, core
        if use_cuda:
            torch.cuda.empty_cache()
        emodel = build(cfg)[1]; emodel.load_state_dict(load_file(wpath)); emodel.to(device)
        summary["kept_checkpoint"] = {"tag": best["tag"], "weights_sha256": sha_file(wpath) if rank == 0 else None}
        write_summary()
        if cfg["fp32_rescore"]:
            t0 = time.time(); RP = cfg["rescore_precision"]
            d32 = os.path.join(fin, "best_" + RP)
            if rank == 0:
                os.makedirs(d32, exist_ok=True)
            if best.get("precision") == RP:  # the kept eval was already scored at this precision: reuse it, do not score again
                if rank == 0:
                    import shutil
                    src = os.path.join(out, "evals", best["tag"])
                    for f in os.listdir(src):
                        if f.endswith(("_preds.jsonl.gz", "_probs.npz")):
                            shutil.copy2(os.path.join(src, f), os.path.join(d32, f))
                    m = json.load(open(os.path.join(src, "metrics.json"), encoding="utf-8"))
                    m32 = {"step": best["step"], "precision": RP, "tf32": False, "reused_from": "evals/" + best["tag"],
                           **{k: m[k] for k in ("val", "ctivsp") if k in m}}
                    timing[RP + "_rescore"] = {"seconds": 0.0, "reused_from": "evals/" + best["tag"]}
            else:
                m32 = {"step": best["step"], "precision": RP, "tf32": False}
                for name in ("val", "ctivsp"):
                    if rows[name]:
                        pr, lg = dist_predict(emodel, rows[name], precision=RP, pooled_path=os.path.join(d32, "pooled_" + name))
                        if rank == 0:
                            preds = save_preds(d32, name, rows[name], pr, lg)
                            m32[name] = quick_metrics(rows[name], pr, preds)
                timing[RP + "_rescore"] = {"seconds": round(time.time() - t0, 1), "cves": sum(len(rows[n]) for n in ("val", "ctivsp")),
                                          "ranks": world if DIST["on"] else 1}
            if rank == 0:
                json.dump(m32, open(os.path.join(d32, "metrics.json"), "w", encoding="utf-8"), indent=1)
                summary["best_" + RP] = {k: v.get("exact_vector_acc") for k, v in m32.items() if isinstance(v, dict)}
                print("[%s] %s scores written: %s" % (utc(), RP, json.dumps(summary["best_" + RP])))
            write_summary()
        if rows.get("heldout"):
            t0 = time.time(); hp = cfg["heldout_precision"]; dh = os.path.join(fin, "heldout_" + hp)
            if rank == 0:
                os.makedirs(dh, exist_ok=True)
            pr, lg = dist_predict(emodel, rows["heldout"], precision=hp, pooled_path=os.path.join(dh, "pooled_heldout"))
            if rank == 0:
                preds = save_preds(dh, "heldout", rows["heldout"], pr, lg)
                summary["heldout_" + hp] = quick_metrics(rows["heldout"], pr, preds)
                json.dump(summary["heldout_" + hp], open(os.path.join(dh, "metrics.json"), "w", encoding="utf-8"), indent=1)
                print("[%s] held-out fold scored (%s): exact %.4f" % (utc(), hp, summary["heldout_" + hp]["exact_vector_acc"]), flush=True)
            timing["heldout_" + hp] = {"seconds": round(time.time() - t0, 1), "cves": len(rows["heldout"]), "ranks": world if DIST["on"] else 1}
            write_summary()
        if cfg["train_set_predictions"]:
            t0 = time.time()
            trows = rows["train"]
            if cfg["train_pred_subset"]:
                trows = sorted(random.Random(cfg["seed"]).sample(trows, cfg["train_pred_subset"]), key=lambda r: r["id"])
            tp = cfg["train_pred_precision"]
            pr, lg = dist_predict(emodel, trows, precision=tp, pooled_path=os.path.join(fin, "pooled_train"))
            if rank == 0:
                preds = save_preds(fin, "train", trows, pr, lg)
                summary["train_fit_" + tp] = quick_metrics(trows, pr, preds)
            timing["train_predictions_" + tp] = {"seconds": round(time.time() - t0, 1), "cves": len(trows), "ranks": world if DIST["on"] else 1}
            write_summary()
        if cfg["determinism_check"]:
            t0 = time.time()
            a_, _ = dist_predict(emodel, rows["val"], bs=cfg["eval_batch_size"], precision="fp32")
            b_, _ = dist_predict(emodel, rows["val"], bs=8, precision="fp32")
            if rank == 0:
                pa = np.stack([x.argmax(1) for x in a_], 1); pb = np.stack([x.argmax(1) for x in b_], 1)
                summary["determinism_check"] = {
                    "precision": "fp32", "batch_sizes": [cfg["eval_batch_size"], 8], "n": int(len(pa)),
                    "items_with_any_metric_flip": int((pa != pb).any(1).sum()),
                    "max_abs_prob_diff": float(max(np.abs(x - y).max() for x, y in zip(a_, b_)))}
            timing["determinism_check_fp32"] = {"seconds": round(time.time() - t0, 1), "cves": 2 * len(rows["val"])}
            write_summary()
        if rank == 0:
            summary["prometheus_window_utc"] = [start_utc, utc()]
            summary["prometheus_pull"] = pull_prometheus(cfg["prometheus"], start_utc, summary["prometheus_window_utc"][1], fin)
            write_summary()
            print("[%s] done: %s" % (utc(), json.dumps(summary)[:600]))
        return 0
    finally:
        if tlog:
            tlog.close()
        if world > 1 and torch.distributed.is_initialized():
            torch.distributed.destroy_process_group()


if __name__ == "__main__":
    sys.exit(main())
