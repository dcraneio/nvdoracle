#!/usr/bin/env python3
"""Zenodo package for an NVDOracle release: the models (encoder weights, gold and per-metric reranker models, confidence lines), the
corpus release and the scored dataset, each as one zip, plus SHA256SUMS and PACKAGE.json (every file inside every zip with its size
and sha256). Unzip nvdoracle-models-*.zip into $NVDORACLE_DATA (it holds models/), the corpus into $NVDORACLE_DATA/release.
Usage: python3 release/package.py MODELS_DIR ENCODER_WEIGHTS CORPUS_DIR DATASET_DIR OUT_DIR VERSION
Ctrl+C stops the build; a zip that was being written is removed."""
import hashlib, json, os, sys, zipfile

from nvdoracle.common import MODELS


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def zip_tree(out, items):
    """items: [(source path, name in zip)]; stored (inputs are already compressed or close to incompressible)"""
    listing = []
    try:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
            for src, arc in items:
                z.write(src, arc); listing.append({"name": arc, "bytes": os.path.getsize(src), "sha256": sha(src)})
    except BaseException:
        if os.path.exists(out):
            os.remove(out)
        raise
    return listing


def walk(root, prefix):
    for dp, _, fs in os.walk(root):
        for f in sorted(fs):
            p = os.path.join(dp, f); yield p, os.path.join(prefix, os.path.relpath(p, root))


def main(models, weights, corpus, dataset, out, version):
    os.makedirs(out, exist_ok=True); pkg = {"version": version, "zips": {}}
    mi = [(weights, "models/" + MODELS["encoder"])]
    for k in ("gold", "pm"):
        mi += list(walk(os.path.join(models, MODELS[k]), "models/" + MODELS[k]))
    lines = MODELS["lines"]; mi.append((os.path.join(models, lines), "models/" + lines))
    plan = {f"nvdoracle-models-{version}.zip": mi,
            f"nvdoracle-{os.path.basename(corpus.rstrip('/'))}.zip": list(walk(corpus, "release/" + os.path.basename(corpus.rstrip('/')))),
            f"nvdoracle-{os.path.basename(dataset.rstrip('/'))}.zip": list(walk(dataset, os.path.basename(dataset.rstrip('/'))))}
    for name, items in plan.items():
        print("writing", name, len(items), "files", flush=True)
        pkg["zips"][name] = {"files": zip_tree(os.path.join(out, name), items)}
        pkg["zips"][name]["sha256"] = sha(os.path.join(out, name)); pkg["zips"][name]["bytes"] = os.path.getsize(os.path.join(out, name))
    pkg["script_sha256"] = sha(__file__)
    json.dump(pkg, open(os.path.join(out, "PACKAGE.json"), "w", encoding="utf-8"), indent=1)
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
        for name in sorted(os.listdir(out)):
            if name != "SHA256SUMS":
                f.write(f"{sha(os.path.join(out, name))}  {name}\n")
    print(json.dumps({k: v["bytes"] for k, v in pkg["zips"].items()}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:7])
