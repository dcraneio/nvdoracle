"""LightGBM model cache for the reranker fits (2026-10-18; keyed on thread count too).

With RR_CACHE set, every fitted model is stored as <RR_CACHE>/<prefix><kind>_<key>.txt.gz, key = sha256(sha256 of the exact training
input -- settings without the thread count, categorical columns, LightGBM version, model kind, matrix shape and dtypes, matrix and
label bytes, group sizes -- + "|n_jobs=<threads>"); a later fit with the same key loads the stored model instead of fitting. A model
predicted in memory is stored only after its reloaded copy reproduces those predictions bit for bit. Each stored model has a .json
sidecar recording kind, threads, LightGBM version, the fitting script and time."""
import datetime, gzip, hashlib, json, os, shutil

import numpy as np

CACHE = os.environ.get("RR_CACHE") or None
_digest = []  # (X, y, hex): the matrix and label digest of the last call, reused for the job's second model


def data_digest(X, y):
    if _digest and _digest[0] is X and _digest[1] is y:
        return _digest[2]
    h = hashlib.sha256(); h.update(np.ascontiguousarray(X).data); h.update(b"|"); h.update(np.ascontiguousarray(y).data)
    _digest[:] = [X, y, h.hexdigest()]
    return _digest[2]


def key(kind, X, y, cnt, params, cat):
    import lightgbm as lgb
    h = hashlib.sha256()
    h.update(json.dumps({"kind": kind, "lightgbm": lgb.__version__, "params": {k: v for k, v in sorted(params.items()) if k != "n_jobs"}, "cat": cat,
                         "shape": list(X.shape), "xdtype": str(X.dtype), "ydtype": str(y.dtype)}, sort_keys=True).encode())
    h.update(b"|key2|data=" + data_digest(X, y).encode())
    if cnt is not None:
        h.update(b"|cnt|"); h.update(np.ascontiguousarray(cnt).data)
    return hashlib.sha256((h.hexdigest() + "|n_jobs=%d" % int(params["n_jobs"])).encode()).hexdigest()


def path(kind, X, y, cnt, params, cat, prefix=""):
    """the cache file for this fit, or None without RR_CACHE"""
    return os.path.join(CACHE, f"{prefix}{kind}_{key(kind, X, y, cnt, params, cat)}.txt.gz") if CACHE else None


def _sidecar(p, kind, n_jobs, script):
    import lightgbm as lgb
    with open(os.path.abspath(script), "rb") as f:
        script_sha = hashlib.sha256(f.read()).hexdigest()
    with open(p[:-len(".txt.gz")] + ".json", "w") as f:
        json.dump({"kind": kind, "n_jobs": int(n_jobs), "lightgbm": lgb.__version__, "script": os.path.abspath(script), "script_sha256": script_sha,
                   "created": datetime.datetime.now().astimezone().isoformat()}, f, indent=1)


def _fit(binary, Xtr, ytr, cnt, params, cat):
    import lightgbm as lgb
    if binary:
        mdl = lgb.LGBMClassifier(**params); mdl.fit(Xtr, ytr, categorical_feature=cat)
    else:
        mdl = lgb.LGBMRanker(objective="lambdarank", **params); mdl.fit(Xtr, ytr, group=cnt, categorical_feature=cat)
    return mdl


def predict(kind, binary, Xtr, ytr, cnt, params, cat, Xte, script, trees=None):
    """(predictions, 'hit' | 'saved' | 'off' | 'roundtrip_mismatch'). binary: classifier probability of class 1, else the lambdarank
    score. trees None: predictions of the full model; a list: one prediction array per tree count (num_iteration=k)."""
    import lightgbm as lgb
    nth = params["n_jobs"]
    if trees is None:
        def bpred(bst): return bst.predict(Xte, num_threads=nth)
    else:
        def bpred(bst): return [bst.predict(Xte, num_iteration=k, num_threads=nth) for k in trees]
    p = path(kind, Xtr, ytr, cnt, params, cat)
    if p and os.path.exists(p):
        with gzip.open(p, "rt") as fh:
            return bpred(lgb.Booster(model_str=fh.read())), "hit"
    mdl = _fit(binary, Xtr, ytr, cnt, params, cat)
    if trees is None:
        pr = mdl.predict_proba(Xte)[:, 1] if binary else mdl.predict(Xte)
    else:
        pr = [mdl.predict_proba(Xte, num_iteration=k)[:, 1] for k in trees] if binary else [mdl.predict(Xte, num_iteration=k) for k in trees]
    if not p:
        return pr, "off"
    txt = mdl.booster_.model_to_string(); again = bpred(lgb.Booster(model_str=txt))
    same = np.array_equal(pr, again) if trees is None else all(np.array_equal(a, b) for a, b in zip(pr, again))
    if not same:
        return pr, "roundtrip_mismatch"
    os.makedirs(CACHE, exist_ok=True); tmp = f"{p}.tmp{os.getpid()}"
    with gzip.open(tmp, "wt", compresslevel=1) as fh:
        fh.write(txt)
    os.replace(tmp, p); _sidecar(p, kind, nth, script)
    return pr, "saved"


def save_model_file(kind, binary, Xtr, ytr, cnt, params, cat, dst, script, prefix=""):
    """fit (or take from the cache) and write the model file dst; 'hit' | 'saved' | 'off'"""
    p = path(kind, Xtr, ytr, cnt, params, cat, prefix)
    if p and os.path.exists(p):
        with gzip.open(p, "rb") as fi, open(dst, "wb") as fo:
            shutil.copyfileobj(fi, fo)
        return "hit"
    _fit(binary, Xtr, ytr, cnt, params, cat).booster_.save_model(dst)
    if not p:
        return "off"
    os.makedirs(CACHE, exist_ok=True); tmp = f"{p}.tmp{os.getpid()}"
    with open(dst, "rb") as fi, gzip.open(tmp, "wb", compresslevel=1) as fo:
        shutil.copyfileobj(fi, fo)
    os.replace(tmp, p); _sidecar(p, kind, params["n_jobs"], script)
    return "saved"
