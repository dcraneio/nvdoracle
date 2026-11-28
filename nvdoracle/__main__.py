"""NVDOracle inference: python -m nvdoracle [--cpus N] STAGE ...

  prepare  an NVD pull -> inputs/ for the CVEs NVD has not scored (nvdoracle/prepare.py)
  predict  inputs/ -> encoder predictions, description and CNA line only (nvdoracle/predict.py; needs a GPU and Docker)
  score    encoder predictions -> picks, confidence and the 95% answers (nvdoracle/score.py)
  system   the CPUs, memory and worker layout a run would use here

--cpus N   use N of the CPUs this process may run on (default: all of them); see nvdoracle/cpus.py.
Repo root on PYTHONPATH (or run from it); extra package folders in NVDORACLE_PYTHONPATH are passed to every stage."""
import argparse, json, signal, sys

from nvdoracle import cpus, predict, prepare, score


def main(argv=None):
    signal.signal(signal.SIGINT, signal.default_int_handler)
    ap = argparse.ArgumentParser(prog="python -m nvdoracle", description=__doc__.split("\n\n")[0])
    ap.add_argument("--cpus", type=int, help="CPUs to use (default: every CPU this process may run on)")
    sub = ap.add_subparsers(dest="stage", required=True)
    prepare.add_args(sub.add_parser("prepare", help="NVD pull -> inputs/ for the CVEs NVD has not scored"))
    predict.add_args(sub.add_parser("predict", help="inputs/ -> encoder predictions (description and CNA line only)"))
    score.add_args(sub.add_parser("score", help="encoder predictions -> picks, confidence, answers"))
    sub.add_parser("system", help="what a run would use on this machine")
    a = ap.parse_args(argv)
    cpus.restrict(a.cpus)
    settings, how = cpus.stage_env(a.cpus); info = {**cpus.describe(), "layout": how}
    print("machine: " + json.dumps(info), flush=True)
    if a.stage == "system":
        print("settings: " + json.dumps(settings)); return 0
    try:
        {"prepare": prepare.main, "predict": predict.main, "score": score.main}[a.stage](a, settings, info)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr); return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
