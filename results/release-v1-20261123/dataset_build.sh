#!/usr/bin/env bash
set -u
R=$BUILD; cd $R/repo; S=<working folder, not published>; D=$NVDORACLE_DATA
export PYTHONPATH=$R/repo:$D/pydeps/analysis2:$D/pydeps/lgbm:$D/pydeps/pyarrow
U=$S/score-unscored-20261026
python3 release/dataset/build.py $D/nvd/nvd-cves-20260926 $D/derived/refs-sections-20261014-gold.jsonl.gz \
  $S/stage4-graded-1025_2207/chain/oof_composed_cves.jsonl.gz $S/confidence-1025_2255/pm-r1/pm_oof_cves.jsonl.gz $S/confidence-1025_2255/pm-r1/pm_rows_oof.npz \
  $D/models/confidence-20261025-graded/lines.json $S/recency-1025_2319/eval/base $U/pun_0,$U/pun_1,$U/pun_2,$U/pun_3 $D/release/scored-20260926
echo rc=$?
