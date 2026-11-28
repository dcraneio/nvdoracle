#!/bin/bash
# Stage 3 pre-check (2026-10-25): the new gold package's light chain stages replayed on the stage-0 baseline's own
# intermediate outputs (expert and spec fits are not rerun: their outputs are taken from the baseline), and score.sh end to end with a
# fresh stage cache in /tmp. Outputs in /tmp/rk3 on the desktop; compared with tests/compare_build.py. Not the stage-4 proof.
set -u
R=$HOME/nvdoracle/repo; G=$R/analysis/reranker/gold; BL=$HOME<working folder, not published>; B=$BL/chain; C=/tmp/rk3/chain; SC=/tmp/rk3/score
export PYTHONPATH=$R:$NVDORACLE_DATA/pydeps/analysis2:$NVDORACLE_DATA/pydeps/lgbm OMP_NUM_THREADS=8 RR_JOBS=8 RR_PROCS=3
D=$NVDORACLE_DATA/derived; LAB=$D/labels-clean-scrubbed-relabel-20260928.jsonl.gz; META=$D/meta-20260926.jsonl.gz; CNA=$D/cna-asof-nvd-20260928.jsonl.gz
SPLIT=$D/gold-20261014/split-gold-20261014.json; SEC=$D/refs-sections-20261014-gold.jsonl.gz
RUNS=$(echo $HOME/nvdoracle/runs/gold-20261014-fold{0,1,2,3,4} | tr ' ' ,)
rm -rf /tmp/rk3/chain /tmp/rk3/score /tmp/rk3/nb /tmp/rk3/stages; mkdir -p $C $SC /tmp/rk3/nb; cp $BL/cache/nb_cache/*.pkl /tmp/rk3/nb/
TT=/tmp/rk3/precheck_times.txt; : > $TT
t() { local n=$1; shift; echo "$(date +%T) >> $n"; /usr/bin/time -f "$n wall_%e_s cpu_%U+%S_s" -a -o $TT "$@" > $C/$n.log 2>&1 || { echo "FAILED $n"; tail -5 $C/$n.log; exit 1; }; }
t secfacts python3 $G/secfacts.py $SEC $C/sections.secfacts.pkl
t table env NB_CACHE_DIR=/tmp/rk3/nb python3 $G/table.py $C/table "$RUNS" bf16 $SPLIT $C/sections.secfacts.pkl 2025
t drift python3 $G/drift.py $C/features_drift_one.npz $C/table/features_one.npz $C/table/candidates.npy $LAB $META $CNA
t kernel python3 $G/kernel_classes.py $C/kernel_cia_classes_gold.json $LAB $META $SPLIT $C/sections.secfacts.pkl
t specfeat python3 $G/spec_features.py $C/features_drift_spec_one.npz $C/features_drift_one.npz $LAB $B/experts_l1_1000_cves.jsonl.gz $C/kernel_cia_classes_gold_cves.jsonl.gz $C/sections.secfacts.pkl $C/table/candidates.npy
t vectors python3 $G/pick_vectors.py $C/pick_vectors_cves.jsonl.gz $C/pick_vectors_check.json $B/experts_l1_1000_cves.jsonl.gz $B/experts_spec_spec1_cves.jsonl.gz $C/table/features_one.npz $C/table/candidates.npy
t compose python3 $G/compose_oof.py $C/oof_composed $LAB $C/features_drift_one.npz $B/experts_l1_1000_cves.jsonl.gz $B/experts_spec_spec1_cves.jsonl.gz $C/pick_vectors_cves.jsonl.gz
echo "$(date +%T) >> score.sh"
RR_STAGE_CACHE=/tmp/rk3/stages /usr/bin/time -f "score2026 wall_%e_s cpu_%U+%S_s" -a -o $TT bash $G/score.sh $HOME/nvdoracle/runs/gold-20261014-test/final/best_fp32/val_preds.jsonl.gz $HOME<working folder, not published> $SC $HOME<working folder, not published> $HOME<working folder, not published> > /tmp/rk3/score.log 2>&1 || { echo "FAILED score"; tail -5 /tmp/rk3/score.log; exit 1; }
SKIP=(--skip "experts per CVE" --skip "experts summary" --skip "experts candidate scores" --skip "experts curve" --skip "experts curve arrays" --skip "global stub" --skip "spec experts per CVE" --skip "spec experts summary" --skip "spec experts candidate scores" --skip "lines" --skip "lines per CVE")
python3 $R/tests/compare_build.py compare --checks $R/tests/compare/ranker_chain.json --ref $B --cand $C --map $B=$C "${SKIP[@]}" --out /tmp/rk3/compare_chain.json
python3 $R/tests/compare_build.py compare --checks $R/tests/compare/ranker_score.json --ref $BL/score2026 --cand $SC --map $BL/score2026=$SC --out /tmp/rk3/compare_score.json
echo "$(date +%T) PRECHECK DONE"
