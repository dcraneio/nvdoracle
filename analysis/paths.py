"""Where the code finds data and writes runs.

NVDORACLE_DATA  inputs, derived files, caches and models (NVD pull, labels, sections, token caches, stage caches)
NVDORACLE_WORK  runs and working folders (encoder run folders, the teacher venv)
Unset, they are <repo>/data and <repo>/work (both git-ignored). Shell entry points use the same two variables and defaults."""
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("NVDORACLE_DATA") or os.path.join(REPO, "data")
WORK = os.environ.get("NVDORACLE_WORK") or os.path.join(REPO, "work")
