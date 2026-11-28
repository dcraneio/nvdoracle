# NVDOracle: recreating NVD's CVSS v3.1 vectors metric by metric from public text

Daniel Crane, December 2026

This is the short paper. The full technical report, with every measurement, run history and tried-and-dropped variant, is
docs/WRITEUP.md ("report" below); section references of the form "report 8.2" point into it, and every number here is taken from it.
The file behind each number, where published, is listed in docs/WRITEUP_SOURCES.md. Code, configs and results are in this
repository; the trained models, the reference corpus and the scored dataset are the release files on Zenodo
(https://doi.org/10.5281/zenodo.24732829), described in the README.

## Abstract

NVD's enrichment of CVE records with a CVSS v3.1 base vector has become sporadic. This paper describes a system that recreates NVD's
vector from public text and attaches a confidence to each metric and to the whole vector, so that answers it is sure of can be used as
they are and the rest routed to a person. A ModernBERT-large encoder reads the CVE description, the vendor's (CNA's) vector and up to
8,192 tokens of fetched reference text; a LightGBM reranker routed by source family assembles one vector, corrects single metrics and
gives the confidences; a 95% answer line is set per source family and era on training CVEs out of fold.

With lines set only on CVEs NVD scored through 2024 and applied to the 23,204 it scored in 2025, Attack Vector, Attack Complexity, User
Interaction and Scope are answered for 99% or more of CVEs, and Privileges Required and the three impacts (the "hard four") for
81.95-95.41%, each at 95% accuracy or above; the whole vector is answered for 50.72% at 95.14%, short of the 70% target. On the
14,833 CVEs NVD first scored in 2026, held out and scored once, the whole vector is answered for 24.40% at 90.52%. About half of that
drop is a changed mix of CVEs and half is lower accuracy within groups, alongside a measured change in how NVD scores. Fetched reference text is worth 5.58
points of exact vector, the largest single gain measured. No reader (open-weight or frontier language model), published scoring rule
or text signal tried beat the system on the rows where it is unsure. The system's scores and confidences for every non-rejected CVE in the
pull, including the 225,356 NVD has not scored, are released with the models, the corpus and the code.

## 1. Introduction

A CVE record is useful to a defender when it carries a severity judgment. For CVSS v3.1 that judgment is a base vector of eight
metrics: Attack Vector AV, Attack Complexity AC, Privileges Required PR, User Interaction UI, Scope S, and the Confidentiality,
Integrity and Availability impacts C, I, A; the score and severity follow from the vector by formula. NVD supplied that vector for most
published CVEs; its enrichment has since become sporadic. Of the 225,356 CVEs in the 2026-09-26 pull without an NVD v3.1 vector,
105,987 were published in 2024-2026 (report 11). The CNA's vector is not a substitute: on CVEs where both exist, NVD kept the CNA's
whole vector for 28.64% in 2024, 15.04% in 2025 and 6.53% in 2026 (report 8.2).

The aim is a mechanical oracle that recreates NVD's per-CVE judgment from public text and says how sure it is of each answer, so that
CVEs it is sure of can be enriched automatically and the rest routed to a person. Targets were set before any model ran: on the whole
vector, at least 95% accuracy on the CVEs the system answers, with at least 70% of CVEs answered (below 70%, too many CVEs would still
need a person for the system to relieve the backlog); the same 95% line is applied per metric.

The paper answers four questions:

- **RQ1.** How closely can a system built from public text match NVD's vector, per metric and on the whole vector?
- **RQ2.** Does a confidence line set on past CVEs hold on later ones?
- **RQ3.** What changed in 2026, the one year held out?
- **RQ4.** Can a stronger reader of the text, a published rule or a cheap signal fix the errors that remain?

Contributions:

- A two-stage system, an encoder and a reranker routed by source family, that gives a vector and a confidence per metric and for the
  whole vector, with 95% lines that hold one year forward per metric (section 4).
- A reference-text corpus cleaned and attributed per CVE, with printed CVSS vectors scrubbed so that the encoder does not read the
  label; it is worth 5.58 points of exact vector (sections 2.3 and 3).
- A measurement of the 2026 change: the drop splits about evenly into a changed mix of CVEs and lower accuracy within groups, alongside
  a fall in NVD's agreement with itself and a stronger worst-case reading of silent text (section 5).
- A negative result: on the rows where the system is unsure, no reader, rule or signal tried beats it (section 6).
- A release: scores and confidences for every non-rejected CVE in the pull, including the 225,356 NVD has not scored, the trained models, the corpus (text where licensed, pointers
  otherwise), and code that rebuilds every result item for item (section 7).

## 2. Data and system

### 2.1 Data

The NVD pull of 2026-09-26 holds 398,385 CVEs, of which 154,617 carry an NVD CVSS v3.1 vector. The target throughout is the vector NVD
assigned when it first scored the CVE in v3.1; a value equal to NVD's counts as right whatever the text supports. CVEs are split by the
year NVD first scored them: training = scored through 2025 (138,785 CVEs, all predicted out of fold by five-fold cross-fit); test =
scored in 2026 (14,833), held out and scored once on 2026-10-15, the result of record. The 23,204 training CVEs scored in 2025 are
reported separately as the most recent training year. Splitting by scoring year rather than publication year matters because NVD's
practice drifts with time and the question a user asks is about CVEs NVD has not scored yet (report 3.1).

### 2.2 How consistent NVD is with itself

NVD's own consistency bounds what agreement with NVD can mean. Two CVEs with identical descriptions carry the same NVD vector on 80.7%
of 24,627 pairs; similar descriptions agree on 68.6% of pairs at estimated Jaccard >= 0.5, rising to 90.9% at >= 0.95 (Figure 1). A
model that matched NVD on every CVE would be matching noise on some of them, and "95% exact vector" is a target above NVD's own
repeatability on identical text. On pairs at Jaccard >= 0.7, AV, AC, UI and S agree at 95.2-99.5% and the hard four at 93.5-95.5%,
the same ordering every published CVSS predictor finds (report 3.2).

![Figure 1. NVD's agreement with itself.](../results/writeup-figures/fig_nvd_self_agreement.svg)

*Figure 1. Left: share of description pairs with the same NVD vector, by how similar the two descriptions are. Right: agreement per
metric on pairs at Jaccard >= 0.7; PR and C are lowest.*

### 2.3 The reference corpus

Each CVE's references were fetched in five rounds (2026-09-26 to 2026-10-13): planned URLs by host, vendor APIs, a sandboxed browser
lane and the Wayback Machine for failed URLs, and bulk sources. Each page is cut into sections attributed to the CVEs that cite it,
taking the CVE's own block on multi-CVE pages; host boilerplate and page furniture are dropped, and CVE record pages, which echo the
label, never count. Of the 154,617 scored CVEs, 97.46% have at least one fetched section. Printed CVSS material is scrubbed: 44,564
reference documents (11.45%) print a CVSS vector, and an encoder that reads NVD's own vector in the text is reading the label. An audit
sharing no code with the scrub found 0 sections printing a CVSS v2 or v3 vector; metric tables written out in words ("Attack Vector:
Network") pass that check and have not been counted across the corpus (report 4, Appendix B).

### 2.4 The system

![Figure 2. The system.](../results/writeup-figures/fig_pipeline.svg)

*Figure 2. Inputs, the two learned stages, the confidence step and the output per CVE. Section numbers in the diagram refer to
the report.*

**Encoder.** ModernBERT-large with eight classification heads, one per metric, reading the description, the CNA's vector as one line,
and the fetched reference sections packed up to 8,192 tokens with a source label on each. Five fold models predict the training CVEs
out of fold; one model on all of them scores new CVEs. Every run is one epoch; settings are in configs/gold (report 5.2).

**Reranker.** The encoder's text cannot carry everything that decides NVD's vector: how an assigner's CVEs have been scored recently,
how often NVD keeps that assigner's CNA values, what similar training descriptions were given. The reranker adds those. For each CVE
it builds up to 32 candidate vectors from the encoder's probabilities (NVD's vector is among them for 90.98% of training CVEs); a
LightGBM ranking model routed by source family picks one; a binary model gives the probability that the pick is exact; and a
per-metric reranker replaces a single metric where it is at least 0.7 sure of a different value (the cutoff was chosen after seeing
2025 and 2026 results). It is deterministic by construction and checked bit for bit (report 5.3-5.4, Appendix E).

**Confidence and lines.** The per-metric confidence is the per-metric reranker's probability for the served value; the whole-vector
confidence is the binary model's probability times the eight per-metric confidences. A 95% line is a confidence threshold set on
training CVEs out of fold, separately per source family and era (up to 2019, 2020-2022, 2023 on): the line is the confidence of the
last CVE in the largest top group whose accuracy is at least 95%. A CVE above the line is answered; the rest still get a vector and are
the ones a person should review. p_exact maps the whole-vector confidence to a calibrated probability that the vector is exact
(report 7.1).

## 3. RQ1: how closely it matches NVD

Out of fold over all 138,785 training CVEs, the served vector equals NVD's on 69.97% of CVEs, against 65.07% for the encoder alone;
per metric it is right on 89.12% (PR) to 97.86% (AC) (report 6.1):

| | AV | AC | PR | UI | S | C | I | A | Exact |
|---|---|---|---|---|---|---|---|---|---|
| Encoder | 93.61 | 97.66 | 87.19 | 95.63 | 97.10 | 90.07 | 90.71 | 92.20 | 65.07 |
| Served | 95.12 | 97.86 | 89.12 | 96.33 | 97.45 | 90.98 | 91.71 | 92.79 | 69.97 |
| Encoder, 2025-scored | 97.29 | 98.01 | 89.54 | 97.50 | 98.03 | 91.22 | 91.39 | 93.42 | 71.82 |
| Served, 2025-scored | 97.65 | 98.13 | 91.94 | 97.93 | 98.21 | 91.98 | 92.58 | 94.23 | 76.14 |

![Figure 3. Per-metric accuracy.](../results/writeup-figures/fig_per_metric_accuracy.svg)

*Figure 3. Hollow markers are the encoder's top value, filled markers the served vector, for the training CVEs out of fold, the
2025-scored CVEs and the 2026 test set.*

The reference text is the largest single contributor. Removing it from the trained encoder at scoring time costs 5.58 points of exact
vector on held-out training CVEs (1,548 CVEs), most on PR (-3.12 points) and the impacts, the metrics the description alone states least
often; on the 2026 test set it costs 3.68 points. No setting change tested on the encoder moved any metric by more than the 0.5-point
bar set from a seed pair (report 5.2).

The misses are about one metric wide. Of wrong picks, 60.0% differ from NVD only on PR and/or C/I/A, and NVD's value is the encoder's
first or second choice on 83.54-90.37% of wrong rows per hard metric (report 6.2). The errors are not vectors the system never
considered; they are one-metric calls between two values the encoder already rates as plausible. Section 6 is about those calls.

**Answer.** Per metric, the system matches NVD on 89.12-97.86% of training CVEs out of fold; on the whole vector, 69.97%. The hard four
are the gap, as they are in NVD's own consistency.

## 4. RQ2: whether the confidence line holds

The lines were set on training CVEs out of fold, so their accuracy on those CVEs is in sample. The check for new CVEs is out of time:
lines set only on CVEs scored through 2024, applied to the 23,204 scored in 2025 (report 7.2):

| | AV | AC | PR | UI | S | C | I | A | Whole vector |
|---|---|---|---|---|---|---|---|---|---|
| Answered | 99.25% | 99.90% | 81.95% | 99.28% | 99.88% | 90.40% | 91.51% | 95.41% | 50.72% |
| Accuracy on answered | 98.02% | 98.18% | 97.18% | 98.16% | 98.25% | 95.06% | 95.30% | 96.00% | 95.14% |

Lines fitted without any 2025 label answer half of the 2025 CVEs on the whole vector and 82-100% per metric, all at or above 95%. This
checks the thresholds, not the models: the encoder and both rerankers were trained with 2025 labels (out of fold by CVE, not by time).
The only out-of-time test of the whole method is 2026 (section 5).

A single line hides the shape of the trade. A risk-coverage curve answers CVEs in order of confidence; read off it, the share of CVEs
that can be answered at each accuracy level is (report 7.3; an upper bound, since each population's own curve is used):

| Population, whole vector | 85% | 90% | 95% | 98% | 99% |
|---|---|---|---|---|---|
| Training, out of fold (138,785) | 70.71% | 57.88% | 40.14% | 24.91% | 17.40% |
| 2025-scored (23,204) | 84.12% | 71.65% | 54.42% | 37.73% | 28.34% |
| 2026 test (14,833) | 41.51% | 28.98% | 6.35% | 4.01% | 3.92% |

![Figure 4. Whole-vector risk-coverage curves.](../results/risk-coverage-20261026/whole_vector.svg)

*Figure 4. Whole-vector risk-coverage curves for the three populations, ranked by p_exact.*

The ranking is good everywhere: per metric, the confidence closes 69-93% of the gap between a random and a perfect ranking in every
population, and the hard four are ranked only a little worse than the easy four (report 7.3).

**Answer.** Yes, one year forward, for the lines: per metric every line holds at 95% or above, and the whole-vector line holds for half
of the CVEs. The whole-vector target of 70% answered is not met in any population.

## 5. RQ3: what changed in 2026

The 14,833 CVEs NVD first scored in 2026 were scored once through the locked system on 2026-10-15. Later configurations were scored on
them again and are labeled; the per-metric replacement cutoff was chosen after seeing 2025 and 2026 results, so the current
configuration is lightly tuned on the test set (report 8.1).

| Configuration | Encoder exact | Pick exact | Answered | Accuracy on answered |
|---|---|---|---|---|
| One-time scoring, 2026-10-15 (of record) | 58.38% | 58.88% | 24.40% | 90.52% |
| Current configuration (later 2026 scoring) | 58.38% | 59.53% | 26.58% | 90.95% |

Per metric, with the current configuration, AV, AC, UI and S are answered for 98.25-99.90% of 2026 CVEs at 95.24-96.55%, and the hard
four for 77.60-89.68% at 92.47-94.94%. Against the 2025-scored CVEs, pick exact fell 17.10 points and the reranker's gain over the
encoder fell from +4.16 points to +0.50; on PR the reranker now subtracts. p_exact is over-confident on 2026 by 1.31-7.18 points per
decile (report 8.1).

Four measurements describe the change (report 8.2):

- **Half mix, half within-group.** Decomposed against 2025 by family, precedent and CNA vector present, the 17.10-point drop in pick
  exact is a changed mix of CVEs (-8.37 points) plus lower accuracy within groups (-8.73).
- **NVD's agreement with itself fell.** Within-year agreement on similar text was 75.44% in 2024, 74.48% in 2025 and 66.52% in 2026.
  On CVEs with similar earlier text, the system matched NVD about as often as NVD matched itself through 2025 (ratio 0.948-1.042) and
  less in 2026 (0.798, on 1,415 CVEs).
- **The drop sits where NVD overrode the CNA.** On CVEs in NVD's published CVMAP audit reports, where NVD kept the CNA's value the
  encoder is within 4 points of its earlier accuracy on every metric in 2026; where NVD overrode it, the encoder lost a further
  10.6-34.1 points on AV, PR, I and A.
- **NVD's worst-case reading strengthened.** NVD's written rule for missing details is the worst case. The share of CVMAP overrides that
  took the worst-case value was 48.3-75.6% per quarter in 2021-2024 with no trend; by metric, A rose from 52.2% in 2024 to 64.9% in
  2025 and 76.6% in 2026, while PR moved the other way (Figure 5).

![Figure 5. The 2026 shift.](../results/writeup-figures/fig_era_shift.svg)

*Figure 5. A: share of NVD's CVMAP overrides that took the worst-case value, by quarter. B: the 2026 test set's exact-vector rate by the
month NVD scored the CVE. C: NVD's agreement with itself on similar text and how often it kept the CNA's whole vector, by year.*

**Answer, as a reading rather than a measurement.** 2026 is a new scoring era with a fuzzy start (mid-2025 to 2026-Q1), in which NVD
applies the same written rules with a stronger worst-case reading where the text is silent, and overrides CNAs more often. The model
learned the earlier reading. This is consistent with every measurement above: the drop concentrates on overridden hard-four metrics;
the reranker, whose columns encode recent practice, stops helping once practice shifts; and NVD's own repeatability falls, as it would
while a convention changes. If the reading is right, recovery needs labels from the new era; retraining on them was not tested.

## 6. RQ4: whether a reader, rule or signal fixes the remaining errors

The errors that remain are one-metric calls on the hard four. On the 2025-scored CVEs, the coin-flip rows (calibrated probability of the
served value between 0.35 and 0.65) number PR 1,792, C 1,393, I 1,341 and A 1,009, and the system is right on 51.14-55.97% of them
(report 9).

**Where the deciding fact sits.** Panels of Claude model readers, blind to which vector was NVD's, read the reference text behind 200
sampled wrong picks. Of the 334 disputed metrics, the two blind reads agreed on 294: the text supports the pick on 101, NVD on 72 and
neither on 3, and is silent on 118. Over all 6,099 wrong 2026 picks, read by Claude Haiku 5.5, per CVE the text supports the pick on
23.7%, NVD on 21.2%, is silent on 28.7% and mixed on 26.4%. Silence is the largest class, and where the text speaks it sides with the
system about as often as with NVD. These are model readings; no human read of these rows exists (report 9.1).

**What was tried** (each against the served output on the same rows; report 9.2-9.4, Appendix D):

| Method | Rows | Result |
|---|---|---|
| Open-weight readers on a 294-metric reader test | 200 blind packets | 32.99-50.68% right, against 40.14% for always answering "silent" and 73.47-80.61% for the Claude readers |
| gpt-oss-20b as adjudicator on the encoder's open decisions | 40,343 decisions | 64.7% right, against 73.8% for the encoder |
| LoRA adapter on gpt-oss-20b, same task | 40,343 decisions | 70.1%, against 73.8% |
| FIRST's worst-case default forced on disputed metrics | 2025-scored CVEs | pick exact 68.87% -> 58.00% |
| NVD's own CVMAP questions asked of gpt-oss-20b, as a final pass | 2025-scored unsure rows | PR 91.84% -> 86.51%; lower on C, I and A as well |
| Five open-weight readers, votes, retrieved examples, prompt variants | fixed screen, 2,000 unsure rows | 24.78-31.40% of decisive changes right (above 50% needed to help) |
| Rationale and rejection-sampling adapters | 500 served-wrong rows | closed at most 17 rows more than the base model |
| Claude Opus 5.5 on the hard four | 800 2026 CVEs | below the served output on every hard metric, before and after its training cutoff |
| Ten coin-flip signals (NVD behavior tie-breaks, product history, privilege and impact phrases, the CNA's value, and others) | 2025-scored coin flips | best +21 CVEs (C, 0.09 points); as reranker columns, none cleared 70 CVEs over both the served output and a shuffled-column null |

![Figure 6. The reader test.](../results/writeup-figures/fig_reader_test.svg)

*Figure 6. Left: each reader's agreement with the panel reads on the 294 metrics, against the always-silent baseline. Right: how each
reader is wrong: stating a value where the panel reads found the text silent, or staying silent where they found a value.*

The open-weight readers fail in a specific way: they state a value where the key is silent, and a reader that cannot tell silence from
evidence cannot adjudicate the rows that need adjudicating. The key was made by Claude readings, so the reader test is a screen, not a
benchmark. Forcing the written worst-case rule lowers agreement because, through 2025, NVD took the higher-scoring value on only 37-64%
of disputes per metric.

**Answer.** No. On the coin flips the reference text does not hold the deciding fact often enough for any reader or signal tried here to
beat the system. The measurements are consistent with those rows being decided by a convention applied where the text is silent, and
section 5 shows that convention moving. This rests on model readings of the text.

## 7. Scoring the rest of NVD and using the output

The system was run over every CVE in the 2026-09-26 pull without an NVD v3.1 vector: 225,356 CVEs. It answers the whole vector for
37.65% and each metric for 86.62-99.84% (AV 97.77%, AC 99.84%, PR 86.62%, UI 97.72%, S 99.82%, C 89.50%, I 92.18%, A 93.33%). By
publication year, the whole vector is answered for 21-36% of CVEs published through 2019, where reference coverage is thin, and 41-50%
of the 2024-2026 backlog. Accuracy on these CVEs cannot be measured. The 41,536 CVEs NVD scored only in CVSS v3.0 give a partial check:
the vector equals NVD's v3.0 vector on 56.38%, a lower bound since v3.1 changed the guidance for several metrics (report 11).

The suggested operating point is the per-metric 95% line, with the whole-vector line as the secondary read. No single bar is imposed:
the released per-CVE confidences let a user set a line at the accuracy their use can bear, and the coverage table of section 4 shows
what each choice buys. On the 2026 test set the hard-four lines gave 92.47-94.94% rather than 95% and p_exact ran high (section 5);
recent unscored CVEs can be expected to behave the same way until the lines are refit on new-era labels.

The release has three parts: the trained models; the reference corpus, with text where the source license allows and pointers
otherwise; and the scored dataset, one row per non-rejected CVE in the pull, with the system's vector, per-metric and
whole-vector confidences, p_exact, and NVD's and the CNA's own vectors beside it. The reranker is
deterministic, every stage is cached, and every result in the report was rebuilt item for item from the repository against the build
it replaced (report 12, Appendix E).

## 8. Related work

**CVSS prediction.** Published predictors report per-metric accuracy, not exact vectors or coverage at a fixed accuracy, and differ in
label source and years, so comparison is rough (report 6.3):

| | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|
| This system, encoder, training CVEs out of fold | 93.61 | 97.66 | 87.19 | 95.63 | 97.10 | 90.07 | 90.71 | 92.20 |
| This system, encoder, 2026 test | 95.10 | 96.54 | 87.72 | 94.20 | 95.38 | 86.65 | 87.53 | 90.01 |
| Jafarikhah et al. 2026, GPT-5, two examples, description only | 89.4 | 84.7 | 71.6 | 89.0 | 76.7 | 76.1 | 78.1 | 68.0 |
| Marchiori et al. 2025, MiniLM embeddings + XGBoost, description only | 89 | 87 | 73 | 87 | 86 | 77 | 77 | 77 |
| Marchiori et al. 2025, best LLM (Gemma 3), zero-shot | 95 | 92 | 48 | 95 | 82 | 62 | 70 | 47 |

Bahmanisangesari (2024), CVSS-BERT (Shahid and Debar 2021) and Airey (2026) predict per metric from descriptions with BERT-family
encoders. Every method finds PR and the impacts weakest. None trains on fetched reference text per CVE; the encoder's lead over the two
description-only methods is 13-24 points on the hard four, largest where the references speak most. AutoCVSS (Sanvito et al. 2025)
raises GPT-4o with retrieved examples on a stratified split; on the hard rows here, retrieved examples did not help because their
majority sides with the served wrong value. Airey's user study finds disagreement often stems from underspecified descriptions, the same
pattern section 6 reaches by a different route.

**NVD's consistency.** Zhang et al. (2023) find 4.4% of entries with identical descriptions scored differently; the identical-text
figure here (19.3% of pairs disagree) is higher because it counts pairs over the full v3.1 history. Wunder et al. (2024) find 68% of
human raters change their own rating on re-scoring; Walkowski et al. (2026) find NVD and CNA disagree on 34.1% of dual-assessed CVEs;
Zhang, Massacci and Zhang (2026) find 73% of CNAs diverge from NVD on at least one metric at the median. Allodi et al. (2018) find
professionals scoring from the description about 46-55% right on the hard four.

**Methods.** Selective prediction and risk-coverage curves follow Geifman and El-Yaniv (2017), with AURC and AUGRC as in Traub et al.
(2024). The reranker uses LightGBM (Ke et al. 2017) with lambdarank (Burges 2010), stacked generalization on out-of-fold predictions
(Wolpert 1992), hard-routed experts (Jacobs et al. 1991) and isotonic calibration (Niculescu-Mizil and Caruana 2005). Boilerplate
removal follows Bar-Yossef and Rajagopalan (2002) and near-duplicate detection Broder (1997). No published CVE reference-text corpus was
found that is cleaned and attributed per CVE, and no published CVSS predictor answers only above an accuracy line.

## 9. Limitations

- **NVD is the target, including its noise.** Accuracy is agreement with NVD, not with the text; the panel reads found the text backing
  the system more often than NVD on wrong picks.
- **Every reading of the text in section 6 is a model reading.** No human read of any row exists.
- **The 2026 result is one shot.** Later rows were measured after seeing it and are labeled; the per-metric replacement cutoff was chosen
  after seeing 2025 and 2026 results.
- **The out-of-time check covers the lines only.** The models were trained with 2025 labels; 2026 is the one test of the whole method.
- **p_exact is over-confident out of era**, by 1.31-7.18 points per decile on 2026.
- **Old CVEs have little text**, and no accuracy can be measured for CVEs NVD never scored.
- **Seed noise is about the size of most variant differences** (+0.48 points of exact vector for one encoder seed change), so variants
  inside that band were not adopted, and some may be real.
- **Leakage gap.** CVSS metric tables written out in words pass the leak check, which matches vector strings only.

## 10. Conclusion

From public text, a system can recreate NVD's CVSS v3.1 vector per metric for most CVEs and say which answers to trust: one year forward, every per-metric 95% line holds, the easy four are answered for nearly every CVE and the hard four
for 81.95-95.41%. The whole vector, needing all eight right at once, reaches half of CVEs at 95%, short of the target. The largest
lever was the reference text, cleaned and attributed per CVE. The 2026 measurements are consistent with NVD's scoring moving toward a stronger
worst-case reading of silent text, and the system's accuracy fell with it. The remaining errors sit mostly where the text is silent,
and no stronger reader of the text tried here closed them. If the reading is right, keeping pace with NVD means refitting on labels of
the era to be matched; that was not tested here.
