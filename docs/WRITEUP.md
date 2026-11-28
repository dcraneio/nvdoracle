# NVDOracle: recreating NVD's CVSS v3.1 vectors metric by metric from public text, with a confidence that says when to trust each answer

Technical report: the full record of the study. The short paper is docs/PAPER.md. Release files: https://doi.org/10.5281/zenodo.24732829.

The figures are emitted by analysis/writeup/figures.py from the files listed in results/writeup-figures/figures.json; the file behind each number, where it is published, is listed by section in docs/WRITEUP_SOURCES.md. Results on the 2026 test set obtained after its one-time scoring on 2026-10-15 are labeled "later 2026 scoring".

## Abstract

NVD's enrichment of CVE records with a CVSS v3.1 base vector has become sporadic. This study builds a system that recreates NVD's
vector from public text and attaches a confidence to each metric and to the whole vector, so that answers it is sure of can be used as
they are and the rest routed to a person. The system has two learned stages: a ModernBERT-large encoder with one classification head
per metric, reading the CVE description, the vendor's (CNA's) vector and up to 8,192 tokens of reference text fetched per CVE; and a
LightGBM reranker, routed by source family, that assembles the eight per-metric distributions into one vector, corrects single metrics
and gives the confidences. A 95% answer line is set per source family and era on training CVEs out of fold.

The main result is per metric. With lines set only on CVEs NVD scored through 2024 and applied to the 23,204 it scored in 2025, Attack
Vector, Attack Complexity, User Interaction and Scope are answered for 99% or more of CVEs, and the four metrics on which NVD and every
model disagree most (Privileges Required and the Confidentiality, Integrity and Availability impacts; the "hard four") for
81.95-95.41%, each at 95% accuracy or above. The whole vector, which needs all eight metrics right at once, is answered for 50.72% at
95.14%, short of the target set before any model ran (70% answered at 95%). This check moves the lines one year forward, not the
models, which were trained with 2025 labels out of fold by CVE but not by time. Out of fold over all 138,785 training CVEs, per-metric
accuracy runs from 89.12% (Privileges Required) to 97.86% (Attack Complexity) and the exact vector is 69.97% (the encoder alone:
65.07%). Fetched reference text is the largest single gain measured: 5.58 points of exact vector to the encoder.

On the 14,833 CVEs NVD first scored in 2026, held out and scored once, the exact vector falls to 58.88% and the whole vector is answered
for 24.40% at 90.52%. Per metric (later scoring), Attack Vector, Attack Complexity, User Interaction and Scope are still answered for
98% or more at 95% or above, and the hard four for 77.60-89.68% at 92.47-94.94%. About half of the drop is a changed mix of CVEs and
half is lower accuracy within groups; NVD's own agreement with itself on similar text fell from 74.48% to 66.52% between 2025 and
2026, and it kept the CNA's whole vector for 6.53% of CVEs against 15.04%, consistent with a stronger worst-case reading of silent text
in 2026.

The errors that remain are one-metric calls on the hard four, often on rows where the reference text is silent. Readers (open-weight
and frontier language models), adapters, published scoring rules and ten text signals were tested on them; none beat the system's own
lean on the rows where the text is silent. Run over the 225,356 CVEs without an NVD v3.1 vector, the system answers each metric for
86.62-99.84% of them and the whole vector for 37.65%; their accuracy cannot be measured. The per-CVE confidences are released with the
scores, so a user can set a line at the accuracy their use can bear. The reranker is deterministic and every stage is cached and
rebuilt item for item from the repository.

## 1. Introduction

### 1.1 The problem
A CVE record is useful to a defender when it carries a severity judgment. For CVSS v3.1 that judgment is a base vector of eight metrics
(section 2), from which the score and severity follow by formula. NVD supplied that vector for most published CVEs; its enrichment has since
become sporadic. Of the 225,356 CVEs in the 2026-09-26 pull without an NVD v3.1 vector, 105,987 were published in 2024-2026
(section 11). The vendor's (CNA's)
vector is not a substitute: on the CVEs where both exist, NVD kept the CNA's whole vector for 28.64% in 2024, 15.04% in 2025 and 6.53%
in 2026 (section 8.2).

### 1.2 The aim
The aim is a mechanical oracle that recreates NVD's per-CVE judgment from public text, without relying on the CNA's score, and that
says how sure it is of each answer, so that CVEs it is sure of can be enriched automatically and the rest routed to a person. Finding
where NVD is internally inconsistent is in scope, because an oracle trained on NVD's labels inherits that inconsistency and its ceiling
depends on it.

### 1.3 Targets, set before any model ran
On the whole vector: accuracy of at least 95% on the CVEs the system answers, with at least 70% of CVEs answered; below 70%, too
many CVEs would still need a person for the system to relieve the backlog. The same 95% line is also applied per metric. This report
leads with the per-metric result and gives the whole-vector result in full against its target; section 10.1 says why.

### 1.4 What this report contains
Section 2 defines the terms. Section 3 describes the data and measures NVD's agreement with itself, which bounds what any model can
reach. Section 4 describes the reference corpus, the largest single piece of work. Section 5 describes the system and how it was
arrived at. Sections 6 to 8 give the results: on training CVEs, on the confidence lines, and on the held-out 2026 set with an analysis
of why 2026 is lower. Section 9 covers what was tried on the remaining errors and what that says about where they come from. Section
10 discusses the results against the targets, against published work and against the study's limits. Section 11 scores the CVEs NVD
has not scored; section 12 covers process and reproducibility; section 13 lists open questions. Appendices hold the run histories, the
fetch detail, the teacher-training set that was built but not used, the detail of the remaining-error attempts, and the
determinism and rebuild records.

## 2. Definitions

- **CVSS v3.1 base vector**: eight metrics with fixed values: Attack Vector AV (N/A/L/P), Attack Complexity AC (L/H), Privileges
  Required PR (N/L/H), User Interaction UI (N/R), Scope S (U/C), and the Confidentiality, Integrity and Availability impacts C, I, A
  (H/L/N). The base score and severity are a fixed function of the vector.
- **NVD vector**: the vector NVD assigned when it first scored the CVE in v3.1. It is the target throughout; a value equal to NVD's
  counts as right, any other value as wrong, whatever the text supports.
- **Hard four**: PR, C, I and A, the four metrics on which NVD disagrees most with itself (section 3.2) and on which every published
  predictor and every model here is weakest. Results are given for all eight metrics unless the subject is the hard four; the other
  four (AV, AC, UI, S) are called the easy four where a contrast is needed.
- **Per-metric accuracy**: for one metric, the share of CVEs whose value equals NVD's value on that metric.
- **Exact vector** (exact-vector accuracy): the share of CVEs whose whole vector equals NVD's, all eight metrics. An exact vector gives
  NVD's score and severity; the reverse does not hold.
- **Pick**: the vector the system outputs for a CVE. Every CVE gets one; "pick exact" is exact-vector accuracy over all CVEs. The
  **served vector** is the pick after the per-metric replacements of section 5.3; where the two are distinguished the text says so.
- **Confidence**: the system's score for how likely a pick is right, whole vector and per metric (section 7).
- **95% line**: a confidence threshold, set on training CVEs only. Ranking those CVEs by confidence, the line is the confidence of the
  last CVE in the largest top group whose accuracy is at least 95%. Lines are set separately per source family and era (section 7).
- **Answered**: the share of CVEs whose confidence is at or above the line. **Accuracy on answered**: the share of answered CVEs that
  are right. Unanswered CVEs still get a pick; they are the ones a person should review.
- **Out of fold**: a prediction for a training CVE made by a model that did not train on it (five-fold cross-fit, section 5.2).
- **Populations**: training = the 138,785 CVEs NVD first scored in v3.1 through 2025, all predicted out of fold; 2025-scored = the
  23,204 of them scored in 2025, the most recent training year; test = the 14,833 CVEs NVD first scored in 2026.
- **Source family**: the group a CVE is routed to by its assigner (Linux kernel, VulDB, GitHub advisories, WordPress, MITRE, each other
  assigner with at least 1,000 training CVEs, and a residual); section 5.3.
- **Era**: three bands of NVD's first scoring year used for the lines: up to 2019, 2020-2022, 2023 on.
- **Unsure row**: a CVE and metric where the encoder head's top probability is under 0.9.
- **Coin flip** (a metric of a CVE): a row where the calibrated probability that the served value is right falls between 0.35 and 0.65.
- **Decisive change**: a row where an added method changes the system's value and exactly one of the two values is NVD's. A method
  helps only if more than half of its decisive changes are right. **Closed**: a row the system has wrong that a method gets right.
- Differences are given in percentage points and as CVE counts (CVEs gained minus CVEs lost).

### 2.1 The system in one picture
Two learned stages and a confidence step (Figure 1). The encoder reads each CVE's text once and gives eight per-metric probability
distributions. The reranker builds candidate vectors from them, picks one, replaces single metrics where its per-metric model is sure,
and gives a confidence. The confidence step compares that confidence with a line set per source family and era on training CVEs, and
answers the CVE or flags it for review. Section 5 gives each part.

![Figure 1. The system.](../results/writeup-figures/fig_pipeline.svg)

*Figure 1. The system: inputs, the two learned stages, the confidence step and the output per CVE.*

## 3. Data, and how consistent NVD is with itself

**In brief.** NVD gives two CVEs with identical descriptions the same vector on 80.7% of pairs, so matching NVD on every CVE is not a
reachable target; the disagreement is largest on the hard four.

### 3.1 The pull and the split
- NVD pull of 2026-09-26: 398,385 CVEs, through the keyed API, pinned by hash. 154,617 carry an NVD CVSS v3.1 vector; 41,536 are
  v3.0-only; 18,412 are rejected. Every NVD v3.1 vector recomputes to NVD's own score and severity (0 mismatches of 154,617), so the
  labels are internally well formed.
- Split by the year NVD first scored the CVE in v3.1 (from the change history): training = scored through 2025 (138,785); test =
  scored in 2026 (14,833), held out and scored once. The 999 CTI-VSP (CTIBench) CVEs are removed from both and scored separately as a
  secondary held-out check. Splitting by scoring year rather than publication year matters because NVD's practice drifts with time
  (section 8.2) and the question a user asks is about CVEs NVD has not scored yet.
- Labels: 206 training labels relabeled where NVD scored the same text differently within the same era. Other same-text CVEs with
  different NVD vectors are kept, so that a consistent reading can fall out of how NVD scored everything else rather than from an
  edited label set.
- Input per CVE: the NVD description; the CNA's vector as of NVD's first scoring, as one line; and reference text fetched per CVE
  (section 4). CWE and CPE are out of scope.

### 3.2 NVD's agreement with itself
Before any model ran, NVD's own consistency was measured, because it bounds what agreement with NVD can mean. Two CVEs with the same
description should, if scoring were a function of the text, carry the same vector.

- Identical descriptions: 24,627 pairs, exact-vector agreement 80.7%; masked-template pairs (version numbers and product names
  replaced) 84.2%.
- Similar descriptions (MinHash over word 3-grams): agreement 68.6% at estimated Jaccard >= 0.5, 80.9% at >= 0.7, 89.5% at >= 0.9,
  90.9% at >= 0.95 (Figure 2, left).
- Of the identical-text disagreements, 26.6% have identical reference lists, so references cannot explain them; if references explained
  every other disagreement, pair agreement would be 94.9%.
- Near-identical descriptions: 4,071 of 28,929 pairs conflict (14.1%); the references favor one side in 26.1% of conflicts.

![Figure 2. NVD's agreement with itself.](../results/writeup-figures/fig_nvd_self_agreement.svg)

*Figure 2. Left: share of description pairs with the same NVD vector, by how similar the two descriptions are, against the
identical-text rate and the rate that would hold if references explained every identical-text disagreement. Right: agreement per
metric on pairs at Jaccard >= 0.7; PR and C are lowest.*

Three things follow. First, agreement rises with similarity but does not reach 100% even for near-copies, so a model that matched NVD
on every CVE would be matching noise on some of them; "95% exact vector" is a target above NVD's own repeatability on identical text.
Second, the disagreement is not spread evenly: on pairs at Jaccard >= 0.7 the easy four agree at 95.2-99.5% and the hard four at
93.5-95.5% (Figure 2, right); this is the same ordering every published CVSS predictor finds (section 6.3), which says the hard four
are hard in the labels, not only in the models. Third, NVD's records are consistent with the reasons it states. NVD publishes
its per-metric reasons: CVMAP is NVD's audit of CNA-submitted vectors, and each report lists, for every metric where NVD overrode the
CNA, a reason from a fixed list ("No privileges needed", "No limiting factors", and so on). All 308 CVSS v3.1 CVMAP reports were
collected (6,614 CVEs, 10,071 per-metric overrides, 2019-2026). NVD's value contradicts its own stated reason on 0.2-4.8% of rows per
reason. Since each reason names a value almost one-to-one (Appendix D.6), this shows that NVD's audit records are internally
consistent, not that the rule behind a reason was applied the same way across CVEs; the inconsistency measured above is between
separate assessments of similar text.

Later, with the system built, the same 28,929 near-identical pairs gave a comparison the other way: on repeated text the system
gives both CVEs the same vector more often than NVD does (89.14% of pairs against 85.93%), and it reproduces NVD's split on 54.7% of
the pairs where NVD's two vectors differ.

## 4. The reference corpus

**In brief.** 97.46% of the 154,617 scored CVEs have fetched reference text, worth 5.58 points of exact vector to the encoder, with
printed CVSS vectors scrubbed so the encoder does not read the label.

### 4.1 Why references, and what they are worth
The first model read the description only. References were added as a measured step: the first encoder with reference sections
reached 65.94% exact on the 2025 validation set, where the description-only bake-off had reached 60.12-62.87% on a smaller one
(Appendix A.1, which notes the sets differ), and removing the sections from the final encoder at scoring time costs 5.58 points of exact
vector on held-out training CVEs and 3.68 on the 2026 test set (section 5.2). Fetching, parsing and cleaning the references then became
the largest single piece of work in the study: five fetch rounds between 2026-09-26 and 2026-10-13, summarized here and detailed in
Appendix B.

### 4.2 How text is counted
Each CVE's fetched text is cut into sections (one per document, or per CVE block inside a shared page) and the CVE is placed in a tier:
**substantial** = at least 300 characters of text specific to that CVE; **thin** = 1-299 such characters; **shared only** = text only from
pages that cover many CVEs without a block for this one; **none** = no reference text. The CVE record pages (nvd.nist.gov, cve.org,
cve.mitre.org) never count: they echo the label. Scope of the pull: 154,617 CVEs with an NVD v3.1 vector, 225,356 without one (NVD
status Modified 125,627, Deferred 51,682, Analyzed 37,615, Awaiting Analysis 5,162, Received 4,588, Undergoing Analysis 682), 18,412
rejected.

### 4.3 What the fetch rounds reached
Each round went after the CVEs the previous one had left without usable text: first the planned URLs by host, then parse fixes and
vendor APIs, then every failed URL through a sandboxed browser lane and the Wayback Machine, then a closeout over the labeled CVEs and
the never-enriched backlog with bulk sources (Patchstack, the WordPress plugin repository, Microsoft's CVRF documents), and last a
cursory pass over the CVEs NVD scored only in v2 or v3.0. The tier counts after each stage:

| Tier, NVD-labeled CVEs | 2026-10-08 | 2026-10-10 | 2026-10-13 | + Exploit-DB slice |
|---|---|---|---|---|
| None | 20,190 | 11,081 | 7,175 | 7,070 |
| Shared only | 8,410 | 9,235 | 9,624 | 9,560 |
| Thin | 11,595 | 13,010 | 13,396 | 13,312 |
| Substantial | 114,422 | 121,291 | 124,422 | 124,675 |

![Figure 3. Reference-text tiers after each fetch stage.](../results/writeup-figures/fig_corpus_tiers.svg)

*Figure 3. The same four states as the table: CVEs with no reference text fell from 20,190 (13.1%) to 7,070 (4.6%) between the
2026-10-08 build and the final corpus with the Exploit-DB slice.*

Of the 10,204 CVEs whose lack of text had been a fetch failure on 2026-10-08, 4,149 reached substantial, 1,764 thin, 1,155 shared only,
and 3,136 still have none. The Exploit-DB repository snapshot is kept as a separate third-party slice (its license differs); read
together with the main corpus it moves none to 7,070 and substantial to 124,675. Coverage as used by the final encoder: of the 154,617
scored CVEs, 97.46% have at least one fetched web section (mean 4.74 sections); CVEs without an NVD v3.1 vector from 2019 on 97.67%;
before 2019 37.3%. That last figure matters for section 11: for old CVEs the system mostly has the description alone.

What stays unrecovered is mostly gone from the web: of the 15,625 URLs refetched in round 3, 5,223 over 6,535 CVEs were still
unrecovered on 2026-10-11, and the largest failure class is page gone (404/410: 2,554), followed by pages the browser reached that
held nothing usable (555), bot challenges (388) and DNS failures (353). Two sources were excluded by policy rather than failure: VulDB
(paywalled) and HackerOne (challenge pages); they are the only source for 627 labeled CVEs, recorded so they can be revisited.

### 4.4 From pages to encoder input
Each parsed document is split into blocks and run through a section builder and a section cleaner; every encoder result in this report
comes from that text. The builder drops host boilerplate (blocks whose normalized text appears on at least max(5, 10%) of one host's
documents), scrubs printed CVSS material in ten ordered rules (vector strings, score phrases, CVSS labels; cells left holding only
metric words or numbers are dropped), and attributes each page to the CVEs that cite it, taking the CVE's own block on multi-CVE pages
and marking pages that name no CVE as shared. The cleaner then removes page furniture, CVSS explainer lines, cookie notices, lines of
80 or more characters that recur across many distinct CVEs, and web shells (pages with no CVE id, no vulnerability vocabulary and a
"Loading..."/"Sign in"-type line among the first 12). Repeated text that carries vulnerability vocabulary is kept and flagged
("[Shared text: same wording in N CVEs]") rather than dropped, after a measurement showed 10,436 of 14,079 shared-page drops carried
such vocabulary and 694 CVEs with no other text had lost such a section. Within a CVE, sections whose token-5-gram set has Jaccard
similarity of at least 0.8 with an earlier section are left out of the packed input.

The final input has 1,079,072 sections (881,576 distinct texts, 433.35 million tokens): the 1,048,628 the cleaner kept from the
2026-10-13 rebuild plus 30,444 from the Exploit-DB slice. The builder and cleaner counts per revision are in Appendix B.3.

**Leakage.** 44,564 reference documents (11.45%) print a CVSS vector, and many print NVD's score, so the scrub is a correctness matter:
an encoder that reads NVD's own vector in the text is reading the label. An audit script sharing no code with the scrub read the
cleaned files on 2026-10-10: 0 sections printed a CVSS v2 or v3 vector in any version, and no CVE in any split had a v3 vector in its
text; 53-54 sections printed a score phrase near "CVSS". One known gap remains: metric tables written out in words ("Attack Vector:
Network") pass the check, which matches vector strings only; they were seen in 220 of 8,867 logic-flaw CVEs and have not been counted
across the corpus (section 13). A second, fully masked copy of the corpus built for a teacher-training set (Appendix C) closes that gap,
and an independent scan of it on 2026-10-25 found 0 sections with any vector form and 0 with NVD's own score near a score word.

### 4.5 Packing into the encoder
The encoder reads up to 8,192 tokens. Sections are ordered CVE-specific before shared text, then by source, shortest first; on overflow
the space after the description is shared fairly across sections; each section starts with a "Source: <stage> | <host>:" label so the
encoder can learn that a Red Hat advisory and a GitHub issue carry different kinds of evidence. In the final encoder 3,064 of the
138,785 training CVEs (2.21%) are packed to the window limit, so some of their section text is trimmed; 91.35% fit within 4,096 tokens.
A check that no coin-flip row is cut at the window and that accuracy is flat across length bands (Appendix D.7) says the window is not
where the hard rows are lost.

### 4.6 Against published work
No located published CVE reference-text corpus is cleaned and attributed per CVE. CyberSecAI's crawl stores reference pages as
converted text with navigation chrome left in, and assigns the content of multi-CVE pages to a CVE only through a language-model
summary; here attribution comes from the page's own text, and every rule's drops are counted. Dropping blocks that repeat across a
host's pages is Bar-Yossef and Rajagopalan's (2002) template idea applied to text blocks instead of links. The 5-token shingles and
Jaccard resemblance follow Broder (1997); Lee et al. (2022) found duplicates in all four NLP training sets they studied, and here
duplicates are removed only within a CVE while identical vulnerability text across CVEs is flagged and kept. Jafarikhah et al. (2026)
remove CVE ids from their input as leaky; no located work removes CVSS prints from reference text, although 11.45% of the fetched
reference documents print a vector.

## 5. The system

**In brief.** An encoder reads each CVE once; a reranker routed by source family adds NVD's recent practice, picks the vector,
corrects single metrics and gives the confidence.

### 5.1 Why two stages
The encoder's natural output is eight separate distributions, one per metric. The exact vector is a joint event over all eight, and the
encoder's text cannot carry everything that decides it: how a given assigner's CVEs have been scored recently, how often NVD keeps that
assigner's CNA values, what the ten most similar training descriptions were given. Those are properties of NVD's practice, not of the
CVE's text. The reranker exists to add them. Its measured contribution (section 6) is +4.16 points of exact vector over the encoder on
the 2025-scored CVEs, concentrated on PR, and +0.50 on 2026; the difference between those two numbers is one of the main findings of
the study (section 8).

### 5.2 Stage 1: the encoder
**Model and training.** ModernBERT-large (395M parameters, 8,192-token window) with eight classification heads, one per metric. Mean
pooling over tokens, the model's own dense-GELU-LayerNorm layer before the heads, no dropout; the heads train at the same learning rate
as the body. Optimizer AdamW (betas 0.9 / 0.999, eps 1e-8), gradient clipping at 1.0, 6% linear warmup then linear decay, no layer-wise
decay. Training in bf16 with gradient checkpointing, data-parallel across two RTX 5070 Ti cards (16 GB each, gradients averaged across
them): each optimizer step covers 32 CVEs, fed in micro-batches of at most 16,384 padded tokens; one epoch. Loss weights decay with the
age of NVD's scoring toward the most recent training year (half-life 5.4 years in the final encoder, 2 years in the earlier v2). At
5.4 years a 2020 label weighs about half of a 2025 label, so the tilt toward recent practice is mild, and the final encoder moved it
away from recency, not toward it. The 5.4 years was taken from a fit of how fast NVD's practice drifts; no saved file reproduces that fit (refits
of the saved drift tables give 2.3-20.0 years, the nearest 5.5), and its effect was never isolated.

**Cross-fit.** Five fold models, each trained on four fifths of the 138,785 training CVEs (3,469 steps) and predicting the fifth, plus
one model on all of them (4,337 steps) that scores new CVEs. The fold models exist so that the reranker can be trained on encoder
output the encoder never saw in training (out of fold); without that, the reranker would learn to trust an encoder that is more
accurate on its own training CVEs than it will be on new ones.

**Checks after the final run.** An independent review of the settings found no implementation defect. It flagged weight decay applied
at about 1/20 of its intended strength, a learning rate chosen in the description-only bake-off, and gradient clipping firing on every
update (median gradient norm before clipping 7.37-8.25). The first two were tested on fold model 0's 27,757 held-out CVEs against a bar
of 0.5 points per metric (set from the one measured seed pair: AV +0.30, AC +0.05, PR +0.09, UI -0.02, S +0.10, C +0.08, I +0.14, A
+0.39, exact +0.48):

| Change | AV | AC | PR | UI | S | C | I | A | Exact |
|---|---|---|---|---|---|---|---|---|---|
| Weight decay at intended strength | +0.08 (+23) | +0.01 (+3) | +0.07 (+19) | -0.02 (-5) | -0.04 (-11) | +0.03 (+9) | -0.12 (-32) | -0.02 (-6) | -0.26 (-71) |
| Learning rate 3e-5 (final: 5e-5) | -0.38 (-106) | -0.01 (-3) | +0.03 (+8) | +0.05 (+14) | -0.05 (-14) | -0.06 (-18) | -0.09 (-25) | -0.01 (-4) | -0.55 (-152) |
| Learning rate 8e-5 | +0.16 (+45) | +0.03 (+7) | +0.28 (+77) | -0.02 (-5) | -0.01 (-2) | -0.10 (-29) | +0.17 (+47) | +0.06 (+18) | +0.19 (+52) |
| Reference sections removed at scoring | -1.80 (-500) | -0.12 (-34) | -3.12 (-867) | -1.34 (-373) | -0.33 (-92) | -1.52 (-423) | -1.65 (-457) | -1.01 (-279) | -5.58 (-1,548) |

No setting change moved any metric past the bar, and none was adopted. The last row is the value of the reference text to the trained
model: removing it costs most on PR (-3.12) and the impacts, the metrics the description alone states least often. The same removal on
the 2026 test set (full model, later 2026 scoring, 2026-10-27) costs 3.68 points of encoder exact (58.37% -> 54.69%; -1,241 / +695
CVEs) and, through the reranker and the current lines, takes the served exact from 59.53% to 56.46% and the answered share from 26.58%
at 90.95% to 21.84% at 88.95%. That is the cost of scoring a new CVE from its description and CNA line alone with the models as
trained; it is not what a description-only model would reach, since the encoder was trained to lean on sections. For scale, the frozen
pretrained model with no fine-tuning reaches 41.5% exact by nearest neighbor or a linear probe, the same as a TF-IDF lookup (41.7%).

**Settings against ModernBERT's published fine-tuning guidance** (Warner et al. 2024): learning rate 5e-5 is inside the paper's sweep
for ModernBERT-large (1e-5 to 8e-5; 5e-5 is its default on MNLI); one epoch is inside its 1-3 epoch sweep; warmup 6% with linear decay
against the paper's 10%; weight decay as noted above; Adam betas and epsilon (0.9, 0.999) and 1e-8 against the paper's (0.9, 0.98) and
1e-6, not tested. The paper selects checkpoints by early stopping; here every run keeps its last step, since the most recent scored year
is inside the training set and there is no later validation year to stop on.

**Dataset cartography.** Dataset cartography over the five fold runs and the full model, in the
form of Swayamdipta et al. (2020) adapted to one-epoch runs, maps which CVEs the encoder learns consistently (Figure 4): in the easiest
third of CVEs the out-of-fold pick is right 98.82% of the time, in the hardest third 16.52%, and 32,025 CVEs are both hard and unstable
across models rather than consistently wrong. By source family, the hard third holds 53.66% of Red Hat and 50.68% of GitHub-advisory
CVEs against 14.16% of kernel and 17.03% of WordPress CVEs. The map is computed from NVD's label, so it describes the encoder, not a
signal available for a new CVE; its use is in section 9, where the hard third is where the remaining errors live.

![Figure 4. Dataset cartography over the final runs.](../results/writeup-figures/fig_cartography.svg)

*Figure 4. Each training CVE placed by how confidently (x) and how consistently (y) the five fold runs and the full model put
probability on NVD's vector while training on it; left colored by CVE count, right by the out-of-fold exact-vector rate of each
cell. Dashed lines are the terciles that define the easy, hard and ambiguous regions. Values beyond the axis limits are clipped
into the edge cells (3,205 CVEs on the left edge, 2,745 on the top edge).*

### 5.3 Stage 2: the reranker
**Candidates.** For each metric, the values with encoder probability >= 0.05 (and always the top value); every combination of them is
a candidate vector, and the 32 with the highest joint probability are kept. NVD's vector is among the candidates for 126,264 of the
138,785 training CVEs (90.98%) and 13,303 of the 14,833 test CVEs (89.69%). Wider lists (any value; 64 vectors) put NVD's vector in the
list more often (96.3% / 97.8%) but gave no better picks and lower coverage, so the list is a bound on the reranker that costs it
little.

**Source families.** CVEs are routed by assigner: Linux kernel; VulDB; GitHub advisories; WordPress (Wordfence, WPScan, Patchstack);
MITRE; every other assigner with at least 1,000 training CVEs as its own family; the rest as "residual". Each family has its own pair of
models (an "expert"), trained on the family's CVEs plus an equal-size random sample (fixed seed) of other families' CVEs. Routing by
family was the largest single reranker gain (Appendix A.2): assigners differ in how much their text states and in how NVD treats them,
and one model over all of them averaged those differences away.

**Columns.** 134 per candidate vector: the encoder's probabilities and ranks for the candidate's values; the share of each value among
training CVEs of the same product, assigner, and assigner+CWE, all-time and in the latest training year, and the drift between the two;
the votes of the 10 most similar training descriptions (TF-IDF); agreement with the CNA's vector; and time windows: each value's share
among the assigner's and assigner+CWE's labels in the 180 days ending 7 days before the CVE's scoring (at least 5 labels), and how often
NVD kept the assigner's CNA values over 365 days. For a CVE scored after the last training label, a window ends at the latest label for
its key instead ("recent windows"). The kernel expert also reads the bug class stated in the kernel commit.

**Models.** A LightGBM ranking model (lambdarank) picks the candidate; its training label is the number of metrics the candidate shares
with NVD's vector (0-8). A LightGBM binary model, trained on whether the candidate equals NVD's vector exactly, gives the probability that
the pick is exact; that is the whole-vector raw confidence. The graded 0-8 label replaced an exact-match label late in the study and
gained on every metric out of fold (AV +109, AC +9, PR +77, UI +15, S +52, C +59, I +215, A +178 CVEs); LambdaMART was built for graded
relevance, and a candidate that matches seven metrics is closer to right than one that matches three.

**Per-metric reranker.** One row per CVE, metric and candidate value (probability >= 0.05, or the top value), with 59 columns scoped to
that metric and value: the encoder's probability, log-probability, rank, gap to the top and the metric's entropy, plus every metric's top
probability and value as context; CNA agreement; the neighbor vote; the product, assigner and assigner+CWE shares, recent shares and
drift; the window shares and CNA acceptance; the kernel bug-class share; description length, section count, neighbor similarity,
publication year; and assigner, CWE and family as categories. Per metric, one ranking model picks the value and one binary model gives
the probability that it is NVD's, across all families. Where its value differs from the whole-vector pick on a metric and that probability
is at least 0.7, it replaces that metric's value. The cutoff 0.7 was the best of four, chosen after seeing 2025 and 2026 results. The
per-metric model exists because the whole-vector pick is a joint decision that can be wrong on one metric while right on seven; a model
that judges one metric at a time, with the other seven as context, catches some of those (2025-scored +259 / -194 CVEs exact).

**The served vector** is the whole-vector pick with those per-metric replacements. Its per-metric confidence is the per-metric reranker's
probability for each served value (section 7).

**LightGBM settings** (every model of both rerankers):

| Setting | Value |
|---|---|
| n_estimators | 800 |
| learning_rate | 0.03 |
| num_leaves | 127 |
| min_child_samples | 100 |
| colsample_bytree | 0.8 |
| subsample, subsample_freq | 0.7, every iteration |
| reg_lambda | 1.0 |
| random_state | 20261002 |
| deterministic, force_col_wise | true, true |
| device | CPU |

Learning curves put 800 trees within 0.06 points of the best tree count on every metric, and a settings search within 0.07 points of the
best settings, so neither was changed.

### 5.4 Determinism and caching, in brief
The reranker is deterministic by construction (LightGBM deterministic=true and force_col_wise=true on CPU with a fixed seed, every
other random draw seeded, stable tie-breaks) and this was checked: LightGBM's default CPU mode changed 227 of 7,161 CVE picks between
repeat fits, deterministic mode was bit-identical, and the GPU build changed 476-495 picks with or without the flag, so it is not used.
Outputs are bit-identical across 1 to 12 threads and across CPU pinning layouts. Every fitted model is cached under a hash of its exact
training input and stored only after a reloaded copy reproduces its predictions bit for bit; every pipeline stage is cached on its code,
inputs, settings and library versions. What determinism does not cover is the choice of seed. Changing only the seed moves picks near the line but leaves the answered
core almost unchanged (11 of 47,339 answered picks change between right and wrong; Appendix E.1). Appendix E.1 gives the full record.

## 6. Results on the training CVEs

**In brief.** Out of fold, the served vector is exact on 69.97% of training CVEs and right per metric on 89.12-97.86%; most misses are
one hard-four metric wide.

### 6.1 Accuracy
All 138,785 training CVEs out of fold, encoder = the encoder's top value, served = the current configuration; the 2025-scored subset
(23,204) separately:

| | AV | AC | PR | UI | S | C | I | A | Exact |
|---|---|---|---|---|---|---|---|---|---|
| Encoder | 93.61 | 97.66 | 87.19 | 95.63 | 97.10 | 90.07 | 90.71 | 92.20 | 65.07 |
| Served | 95.12 | 97.86 | 89.12 | 96.33 | 97.45 | 90.98 | 91.71 | 92.79 | 69.97 |
| Encoder, 2025-scored | 97.29 | 98.01 | 89.54 | 97.50 | 98.03 | 91.22 | 91.39 | 93.42 | 71.82 |
| Served, 2025-scored | 97.65 | 98.13 | 91.94 | 97.93 | 98.21 | 91.98 | 92.58 | 94.23 | 76.14 |

![Figure 5. Per-metric accuracy, encoder and served vector, three populations.](../results/writeup-figures/fig_per_metric_accuracy.svg)

*Figure 5. Hollow markers are the encoder's top value, filled markers the served vector, for the training CVEs out of fold, the
2025-scored CVEs and the 2026 test set (section 8). The reranker's gain is largest on PR and smallest on 2026, where it adds little on
any metric.*

Three readings. The easy four sit at 93.6-97.7% for the encoder alone and the reranker adds 0.2-1.5 points (AV +1.51, AC +0.20, UI
+0.70, S +0.35); the hard four sit at 87.2-92.2% and the reranker adds 0.6-1.9 points, most on PR (+1.93 over all training CVEs, +2.40
on the 2025-scored). The 2025-scored CVEs are easier than the training population as a whole on every metric (encoder exact
71.82% against 65.07%). Recency is built into both stages: the encoder's loss is weighted toward recent scoring (section 5.2), and
the reranker's recent-practice columns and time windows were measured gains (section 5.3, Appendix A.2). How much of the encoder's
lead on 2025 comes from the weighting, from more fetched text on recent CVEs, or from 2025's mix of CVEs was not separated. And the gap between per-metric and exact accuracy is the arithmetic of a joint event: at the
served per-metric rates, eight independent decisions would give an exact rate near 60%; the realized 69.97% is well above that
because errors cluster on the same hard CVEs rather than spreading one per CVE.

The final encoder against its predecessor (v2), on the 115,581 CVEs both cross-fits held out: exact 63.72% vs 62.31% (+1.41 points,
net +1,628 CVEs), ahead in all five folds (+0.62 to +1.93); per metric AV +0.62, AC +0.04, PR +0.78, UI +0.14, S +0.04, C +0.40, I
+0.40, A +0.25. The gain came from the fuller corpus, the source-labeled packing and the longer recency half-life together; the pieces
were not isolated. On CTI-VSP, the secondary held-out set, the full model scores 70.27% exact in fp32.

### 6.2 Where the errors are
The misses are about one metric wide. Of wrong picks, 60.0% differ from NVD only on PR and/or C/I/A, and fixing those alone would make
the pick 87.2% exact; NVD's value is the encoder's first or second choice on 83.54-90.37% of wrong rows per hard metric. Of the wrong
picks, NVD's vector is outside the 32 candidate vectors for 29.99% on training CVEs out of fold (12,521 of 41,745), 25.92% on the
2025-scored CVEs (1,445 of 5,574) and 25.09% on 2026 (1,530 of 6,099); the rest have NVD's vector in the list and ranked below the pick.
A cutoff of 0.02 with 64 vectors brings the 2025-scored count outside the list from 1,445 to 771, but the wider lists gave no better
picks. The errors, in other words, are not vectors the system never considered; they are one-metric calls between two values the
encoder already rates as plausible. Section 9 is about those calls.

### 6.3 What published work reaches
No published CVSS predictor reports exact-vector accuracy against NVD or answers only above an accuracy line, so the comparison is per
metric, and only roughly: the papers differ in label source (NVD, MITRE/CNA, or mixed), years and input.

| | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|
| This study, encoder, training CVEs out of fold | 93.61 | 97.66 | 87.19 | 95.63 | 97.10 | 90.07 | 90.71 | 92.20 |
| This study, encoder, 2026 test | 95.10 | 96.54 | 87.72 | 94.20 | 95.38 | 86.65 | 87.53 | 90.01 |
| Jafarikhah et al. 2026, GPT-5, two examples, description only | 89.4 | 84.7 | 71.6 | 89.0 | 76.7 | 76.1 | 78.1 | 68.0 |
| Marchiori et al. 2025, MiniLM embeddings + XGBoost, description only | 89 | 87 | 73 | 87 | 86 | 77 | 77 | 77 |
| Marchiori et al. 2025, best LLM (Gemma 3), zero-shot | 95 | 92 | 48 | 95 | 82 | 62 | 70 | 47 |

Bahmanisangesari (2024; DistilBERT with a source identifier, NVD v3 labels) reports a 91.96% average over the eight metrics without a
per-metric table; CVSS-BERT (Shahid and Debar 2021) and Airey (2026) predict per metric from descriptions with BERT-family encoders.
Every method finds PR and the impacts weakest, the same ordering as here. None trains on fetched reference text per CVE, which section
5.2 shows is worth 5.58 points of exact vector to this encoder; the encoder's lead over the two description-only methods is 13-24 points
on the hard four and 1-20 on the easy four, so the lead is largest exactly where the references speak most. Airey's user study finds
disagreement "often stems from underspecified descriptions rather than model error alone", the same pattern section 9 reaches by a
different route.

## 7. Confidence and the answer lines

**In brief.** With lines set a year back, the hard four are answered for 81.95-95.41% of 2025 CVEs and the whole vector for 50.72%,
all at 95% or above, and the confidence ranks right answers ahead of wrong ones in every population.

### 7.1 Construction
- Per-metric confidence: the per-metric reranker's probability for the served value.
- Whole-vector confidence: the whole-vector raw confidence times the eight per-metric confidences. The product was adopted after it
  raised the whole-vector answered share from 34.11% at 94.88% to 37.25% at 95.06%; a confidence that ignores how sure each metric is
  answers CVEs whose pick is sure as a whole but shaky on one metric, and those are where the answered errors sat.
- 95% lines, one per family and era (eras: up to 2019, 2020-2022, 2023 on), set on all 138,785 training CVEs out of fold; a segment with
  under 1,000 CVEs takes its family's line, then the overall line. 24 family-era segments have their own whole-vector line. One pooled
  line was tried first and held overall (95.09%) but not in 2016-2022 (89.9-94.2%); lines per family and era hold the realized accuracy
  within a weighted spread of 1.30 points across segments.
- p_exact: the whole-vector confidence mapped to the observed exact rate on training CVEs (isotonic regression, same segments), so that
  each CVE carries a calibrated probability that its vector is exact.

### 7.2 Answered share and accuracy on answered
Training CVEs (the lines were set on these rows, so this is in sample):

| | AV | AC | PR | UI | S | C | I | A | Whole vector |
|---|---|---|---|---|---|---|---|---|---|
| Answered | 97.07% | 99.76% | 78.54% | 98.47% | 99.49% | 88.02% | 90.56% | 92.83% | 37.25% |
| Accuracy on answered | 96.36% | 97.95% | 95.68% | 96.77% | 97.66% | 95.20% | 95.21% | 95.49% | 95.06% |

On the 2025-scored CVEs with the same lines, the whole vector is answered for 52.20% at 95.14%. The check that matters for new CVEs is
out of time: lines set only on CVEs scored through 2024, applied to the 23,204 scored in 2025:

| | AV | AC | PR | UI | S | C | I | A | Whole vector |
|---|---|---|---|---|---|---|---|---|---|
| Answered | 99.25% | 99.90% | 81.95% | 99.28% | 99.88% | 90.40% | 91.51% | 95.41% | 50.72% |
| Accuracy on answered | 98.02% | 98.18% | 97.18% | 98.16% | 98.25% | 95.06% | 95.30% | 96.00% | 95.14% |

The lines hold 95% one year forward: lines fitted without any 2025 label answer half of the 2025 CVEs on the whole vector and
82-100% per metric, all at or above 95%. This is a check of the thresholds, not of the models: the encoder and both rerankers were
trained with 2025 labels (out of fold by CVE, not by time), so their confidences on 2025 CVEs already carry 2025 practice. The only
out-of-time test of the whole method is the 2026 set (section 8). Figure 8 (section 8.1) puts these two tables beside the 2026 result.

### 7.3 Risk-coverage curves and their areas
A single operating point hides the shape of the trade. A risk-coverage curve answers CVEs in order of confidence and plots the error
among those answered against the share answered; the 95% line is one point on it. Following Traub et al. (2024), the whole curve is
summarized by two areas: AURC, the area under the selective-risk curve, and AUGRC, the area under the generalized-risk curve (errors
among those answered as a share of all CVEs), which reads as the average share of CVEs that are answered and wrong. Lower is better for
both. Each is set between two references: random (a confidence unrelated to correctness) and oracle (every right answer ranked above
every wrong one); "gap closed" is (random - area) / (random - oracle), 0 for no ranking ability and 1 for a perfect ranking. Coverage at
a given accuracy here is read off each population's own curve, so it is an upper bound, not the operating lines above.

Whole vector, ranked by p_exact:

| Population | Exact | AURC | AUGRC | AUGRC oracle | AUGRC random | Gap closed (AURC / AUGRC) | Coverage at 95% / 90% |
|---|---|---|---|---|---|---|---|
| Training, out of fold (138,785) | 69.97% | 0.099627 | 0.074520 | 0.045094 | 0.150157 | 0.8032 / 0.7199 | 40.14% / 57.88% |
| 2025-scored (23,204) | 76.14% | 0.065565 | 0.051282 | 0.028460 | 0.119290 | 0.8336 / 0.7487 | 54.42% / 71.65% |
| 2026 test (14,833) | 59.53% | 0.190500 | 0.127361 | 0.081893 | 0.202353 | 0.6937 / 0.6225 | 6.35% / 28.98% |

Coverage at five accuracy levels, read off the same curves at full resolution (results/writeup/coverage_levels.json, emitted by
analysis/writeup/coverage_levels.py from the inputs risk_coverage.json hashes; its 90% and 95% values equal those above). Whole vector,
ranked by p_exact:

| Population | 85% | 90% | 95% | 98% | 99% |
|---|---|---|---|---|---|
| Training, out of fold (138,785) | 70.71% | 57.88% | 40.14% | 24.91% | 17.40% |
| 2025-scored (23,204) | 84.12% | 71.65% | 54.42% | 37.73% | 28.34% |
| 2026 test (14,833) | 41.51% | 28.98% | 6.35% | 4.01% | 3.92% |

Per metric, the hard four (AV, AC, UI and S are answered for 99.33% or more of CVEs at 95% in every population):

| Population | Metric | 95% | 98% | 99% |
|---|---|---|---|---|
| Training, out of fold (138,785) | PR | 82.90% | 63.69% | 50.02% |
|  | C | 89.64% | 74.66% | 63.75% |
|  | I | 91.89% | 77.70% | 66.77% |
|  | A | 94.78% | 81.83% | 71.18% |
| 2025-scored (23,204) | PR | 92.03% | 79.73% | 72.10% |
|  | C | 92.61% | 76.35% | 66.57% |
|  | I | 94.15% | 79.91% | 70.73% |
|  | A | 98.65% | 88.57% | 80.87% |
| 2026 test (14,833) | PR | 77.28% | 56.12% | 33.74% |
|  | C | 74.33% | 51.97% | 36.02% |
|  | I | 75.00% | 52.69% | 39.22% |
|  | A | 85.81% | 67.39% | 54.51% |

Ranked by the uncalibrated whole-vector confidence instead, AUGRC is 0.075625 (training) and 0.127294 (2026): the calibration changes
the ranking little, as it should, since isotonic regression is monotone. p_exact is calibrated on the training CVEs, so its training
figures are in sample.

Per metric, AUGRC and gap closed (per-metric confidence):

| Population | | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|---|
| Training, out of fold (138,785) | AUGRC | 0.004453 | 0.001848 | 0.018320 | 0.003432 | 0.002162 | 0.012755 | 0.011076 | 0.009009 |
| | Gap closed | 0.8593 | 0.8452 | 0.7442 | 0.8440 | 0.8521 | 0.7885 | 0.7989 | 0.8085 |
| | Accuracy | 95.12 | 97.86 | 89.12 | 96.33 | 97.45 | 90.98 | 91.71 | 92.79 |
| 2025-scored (23,204) | AUGRC | 0.001048 | 0.001097 | 0.010329 | 0.001084 | 0.000939 | 0.010807 | 0.009400 | 0.005676 |
| | Gap closed | 0.9329 | 0.8998 | 0.8090 | 0.9144 | 0.9115 | 0.7942 | 0.8063 | 0.8523 |
| | Accuracy | 97.65 | 98.13 | 91.94 | 97.93 | 98.21 | 91.98 | 92.58 | 94.23 |
| 2026 test (14,833) | AUGRC | 0.004707 | 0.004352 | 0.023008 | 0.006154 | 0.005411 | 0.025800 | 0.024451 | 0.016129 |
| | Gap closed | 0.8465 | 0.7779 | 0.7207 | 0.8114 | 0.7998 | 0.6934 | 0.6960 | 0.7451 |
| | Accuracy | 95.16 | 96.51 | 87.53 | 94.69 | 95.43 | 87.00 | 87.49 | 90.17 |

![Figure 6. Whole-vector risk-coverage curves, three populations.](../results/risk-coverage-20261026/whole_vector.svg)

*Figure 6. Whole-vector risk-coverage curves for the three populations, ranked by p_exact.*

![Figure 7. Per-metric risk-coverage curves, 2026 test.](../results/risk-coverage-20261026/risk_coverage_test_2026.svg)

*Figure 7. Per-metric risk-coverage curves on the 2026 test set. The same figures for the training and 2025-scored CVEs sit beside
this one in the same results folder.*

The areas separate two things the operating point mixes: how good the ranking is and how good the underlying accuracy is. The ranking
is good everywhere: the confidence closes 69-93% of the gap between random and oracle on every metric and population, and the hard
four are ranked only a little worse (0.74-0.81 gap closed on training) than the easy four (0.84-0.86). What changes on 2026 is less the
ranking (gap closed falls by 0.09-0.12 per metric against the 2025-scored CVEs, and by 0.01-0.10 against the training population) than
the accuracy under it: with 59.53% exact instead of 76.14%, even a good ranking has fewer right answers to put first, and the
whole-vector coverage at 95% read off the curve falls from 54.42% to 6.35%. On 2026 the ranking holds up and the accuracy under it
does not reach the line, though p_exact itself is over-confident there (section 8.1).

## 8. The 2026 test

**In brief.** On 2026 the whole vector is answered for 24.40% at 90.52% (result of record); about half the drop is a changed mix of
CVEs and half is lower accuracy within groups, alongside measured changes in how NVD scores.

### 8.1 The result of record
The 14,833 CVEs NVD first scored in 2026 were scored once through the locked encoder and reranker on 2026-10-15; that is the result of
record. Later configurations were scored on them again and are labeled.

| Configuration | Encoder exact | Pick exact | Answered | Accuracy on answered |
|---|---|---|---|---|
| One-time scoring, 2026-10-15 (of record) | 58.38% | 58.88% | 24.40% | 90.52% |
| Recent windows (later 2026 scoring) | 58.38% | 59.15% | 26.35% | 90.41% |
| + per-metric replacement (later) | 58.38% | 59.43% | 26.35% | 90.41% |
| + 0-8 ranking label and current confidence lines (later; current) | 58.38% | 59.53% | 26.58% | 90.95% |

The later rows are not only later: the per-metric replacement cutoff (0.7) was chosen as the best of four after seeing 2025 and 2026
results, so the current configuration is lightly tuned on the test set. The of-record row is not.

Against the 2025-scored training CVEs: encoder exact 71.82% -> 58.38%; pick exact 75.98% -> 58.88% (-17.10 points); answered 51.47%
-> 24.40% (-27.07); accuracy on answered 95.04% -> 90.52%. The reranker's gain in exact vector over the encoder fell from +4.16 points
(2025) to +0.50 (2026).

Per metric, 2026:

| | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|
| Encoder | 95.10 | 96.54 | 87.72 | 94.20 | 95.38 | 86.65 | 87.53 | 90.01 |
| Served | 95.16 | 96.51 | 87.53 | 94.69 | 95.43 | 87.00 | 87.49 | 90.17 |
| Served, 2025-scored, for comparison | 97.65 | 98.13 | 91.94 | 97.93 | 98.21 | 91.98 | 92.58 | 94.23 |

Served minus encoder, in points, 2025-scored: AV +0.36, AC +0.12, PR +2.40, UI +0.43, S +0.18, C +0.76, I +1.19, A +0.81; 2026:
AV +0.06, AC -0.03, PR -0.19, UI +0.49, S +0.05, C +0.35, I -0.04, A +0.16. On 2026 the reranker adds little over the encoder on any
metric, and on PR it subtracts.

With the lines set on training CVEs only:

| | AV | AC | PR | UI | S | C | I | A | Whole vector |
|---|---|---|---|---|---|---|---|---|---|
| Answered | 99.43% | 99.78% | 77.60% | 98.25% | 99.90% | 81.63% | 84.82% | 89.68% | 26.58% (3,943) |
| Accuracy on answered | 95.31% | 96.55% | 94.94% | 95.24% | 95.47% | 92.91% | 92.47% | 93.84% | 90.95% |

![Figure 8. Answered share and accuracy on answered, per metric and whole vector.](../results/writeup-figures/fig_confidence_per_metric.svg)

*Figure 8. The tables of sections 7.2 and 8.1 as one picture. Top: share of CVEs answered at the 95% line. Bottom: accuracy on those
CVEs against the 95% target. The hard four and the whole vector are where answered share is lost, and 2026 is where accuracy on
answered falls under the target.*

Against the targets: on the whole vector, 26.58% of 2026 CVEs are answered at 90.95%, far short of 70% answered at 95%. Per metric, AV,
AC, UI and S are answered on 98-100% of 2026 CVEs at 95% or above; PR, C, I and A on 77.60-89.68% at 92.47-94.94%. p_exact on 2026 is
over-confident: mean 62.98% against 59.53% exact (Brier score 0.1744), every decile except the lowest by 1.31-7.18 points, top decile
98.41% predicted against 93.73% realized. As an upper bound, not an operating point: with per-metric lines set on each population
itself, all eight metrics clear their line for 71.38% of 2025-scored CVEs (83.88% exact on that set) and 49.07% of 2026 CVEs (79.60%
exact). The shortfall from 95% on 2026 comes with the change described next, not from how the lines are set: the same lines held one
year forward on models that had seen that year's practice (section 7.2).

By source family (one-time scoring): kernel 61.5% answered at 94.8%; VulDB 43.9% at 94.3%; GitHub advisories 6.3% at 90.6%; residual
17.0% at 87.4%; MITRE 11.0% at 84.8%. By month of NVD scoring, pick exact goes from 63.76% (January) to 49.75% (September), with no
single step (Figure 9, B).

### 8.2 Why 2026 is lower
Four measurements, then a reading.

**The drop is half mix, half within-group.** Groups were formed by family x precedent (an earlier description at Jaccard >= 0.5) x CNA
vector present, and 2026 was decomposed against 2025 (14,777 of the 14,833 2026 CVEs matched a 2025 group; 56 fell back to their
family's rate). Pick exact -17.10 points = mix -8.37 [95% interval -8.88, -7.35]
+ within -8.73 [-10.13, -7.80]; answered -27.07 = mix -16.32 + within -10.74. Reweighting 2025 to 2026's mix gives pick exact 67.80% and
answered 34.90%: a 2025 model would have lost 8-17 points on 2026's mix of CVEs even if NVD had scored exactly as before. A classifier
tells the two years apart at AUC 0.7534, driven by family. Precedent is not the driver: CVEs with a near-duplicate earlier description
drop 13.3 points, those without 15.3.

**NVD's own agreement fell.** Within-year agreement on similar text (Jaccard >= 0.5): 2024 75.44%, 2025 74.48%, 2026 66.52%. NVD kept
the CNA's whole vector on 28.64% / 15.04% / 6.53% of CVEs that had one (Figure 9, C). On CVEs with similar earlier text (Jaccard >=
0.7), the system's pick exact divided by NVD's agreement with itself on the same CVEs is 0.948-1.042 for 2021-2025 and 0.798 for 2026
(1,415 CVEs, 9.54% of the 2026 set): through 2025 the system matched NVD about as often as NVD matched itself; in 2026 it does not,
which says NVD moved, not only that the CVEs got harder.

**The drop sits where NVD overrode the CNA.** On CVEs in CVMAP reports, encoder accuracy, 2025-or-earlier / 2026:

| | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|
| CNA value kept by NVD | 94.2 / 97.6 | 96.9 / 95.7 | 88.7 / 92.7 | 95.9 / 95.0 | 95.5 / 93.8 | 91.8 / 91.4 | 91.6 / 91.8 | 91.4 / 94.2 |
| CNA value overridden by NVD | 76.5 / 42.4 | 95.5 / 94.7 | 68.3 / 56.0 | 89.6 / 88.8 | 96.5 / 92.4 | 79.9 / 73.3 | 83.0 / 70.4 | 82.8 / 72.2 |

Where NVD kept the CNA's value, the encoder is within 4 points of its earlier accuracy on every metric in 2026, up on four and down on
four. Where NVD overrode it, the encoder was already weaker, and on AV, PR, I and A it lost a further 10.6-34.1 points in 2026 (C 6.6;
AC, UI and S under 5). By NVD's stated reason, the encoder reproduces "no race condition" (AC), "unclear if scope change occurs" (S)
and "user interaction not identified" (UI) at 92.0-98.4% through 2025; PR and impact reasons at 58.6-86.8% through 2025 and 40.0-83.9%
in 2026. The overrides that moved are the hard-four overrides.

**NVD's worst-case reading strengthened.** NVD's written rule for missing details is the worst case ("NVD enrichment efforts will assign
CVSS metric values using a worst case scenario approach"). The share of CVMAP overrides where NVD took that value (AV:N, AC:L, PR:N,
UI:N, C/I/A:H; S has no worst-case rule), by the date of NVD's assessment in the report: 48.3-75.6% per quarter in 2021-2024 with no
trend (the 75.6% is 2024-Q2, on 45 rows); 2025-Q1 to Q4 62.9%, 69.7%, 72.0%, 50.9%; 2026-Q1 to Q3 58.7%, 70.0%, 73.9%, and 75.0% for
2026-Q4 through October 18 (312 rows) (Figure 9, A). By metric, 2024 / 2025 / 2026: AV 73.2 / 78.4 / 80.2, AC 96.4 / 90.3 / 94.1, PR
37.8 / 52.7 / 42.3, UI 81.7 / 69.3 / 82.5, C 53.4 / 50.3 / 53.9, I 43.2 / 46.7 / 48.4, A 52.2 / 64.9 / 76.6. A and UI move most; PR
moves the other way (NVD more often reading a mentioned "user" as PR:L). Binned instead by NVD's first v3.1 scoring date from the pull,
quarters differ by at most 1.7 points and metric-years by at most 2.3, and the series ends in 2026-Q3.

![Figure 9. The 2026 shift.](../results/writeup-figures/fig_era_shift.svg)

*Figure 9. A: share of NVD's CVMAP overrides that took the worst-case value, by quarter of NVD's assessment (quarters with fewer than
15 rows omitted; the 2024-Q2 point is 45 rows). B: the 2026 test set's exact-vector rate by the month NVD scored the CVE (result of
record). C: NVD's agreement with itself on similar text and how often it kept the CNA's whole vector, by scoring year.*

A defect also contributed and was fixed: time-window columns that were empty for CVEs scored after the last training label ("recent
windows", section 5.3). Fixing them moved 2026 pick exact 58.88% -> 59.15% and answered 24.40% -> 26.35%, a small part of the gap.

**Reading, not a measurement.** 2026 is a new scoring era with a fuzzy start (mid-2025 to 2026-Q1 in the series above), in which NVD
applies the same written rules with a stronger worst-case reading where the text is silent, and overrides CNAs more often. The model
learned the earlier reading, which the mild recency weighting of section 5.2 did little to prevent; whether a shorter encoder half-life would
have helped was not measured (a 2-year half-life on the per-metric reranker answered 26.19% of 2026 CVEs against 26.58% without it). This is consistent with every measurement above: the drop concentrates on overridden hard-four metrics;
the reranker, whose columns encode recent practice, stops helping once practice shifts; NVD's own repeatability on similar text falls,
as it would while a convention changes; and the per-metric confidence still ranks well (section 7.3) while the accuracy under it has
moved. If the reading is right, recovery needs labels from the new era. No reader tried in section 9 closed the gap;
retraining on new-era labels was not tested.

## 9. What was tried on the remaining errors

**In brief.** No reader, rule or signal tried beat the system on the rows where it is unsure; silence is the most common reading of the
reference text there, though not a majority.

The errors that remain after the reranker are one-metric calls on the hard four (section 6.2). This section reports what was tried on
them, in rough order of the question being asked: where does the deciding fact sit; can a stronger reader find it; can a rule or a
convention supply it; can a cheap signal separate the calls. Each attempt was measured against the served output on the same rows;
the detail of each is in Appendix D.
On the 2025-scored CVEs the coin-flip rows number PR 1,792, C 1,393, I 1,341 and A 1,009, and the system is right on 55.97%, 54.49%,
53.24% and 51.14% of them: close to chance by construction.

### 9.1 Where the deciding fact sits
Panels of Claude model readers, blind to which vector was NVD's, read the reference text behind 200 sampled wrong picks, and Claude Haiku
5.5 read every 2025 and 2026 wrong pick (Appendix D.1, D.3). Of the 334 disputed metrics in the 200, the two blind reads agreed on 294:
the text supports the pick on 101, NVD on 72 and neither on 3, and is silent on 118. Over the 6,099 wrong 2026 picks, per CVE, it
supports the pick on 23.7%, NVD on 21.2%, is silent on 28.7% and mixed on 26.4%. Silence is the largest class, and where the text
speaks it sides with the system about as often as with NVD. These are model readings; no human read of these rows exists.

### 9.2 Whether a stronger reader finds it
Every candidate reader answered the same 200 blind packets, scored on the 294 metrics the two panel reads agreed on (Figure 10;
Appendix D.2). The Claude readers reach 73.47-80.61% and the open-weight readers 32.99-50.68%, three of them below the 40.14% of always
answering "silent", mostly because they state a value where the text is silent. The key was made by Claude readings, so this is a screen,
not a benchmark. Language-model adjudicators stayed below the encoder on its open decisions: a full gpt-oss-20b pass reached 64.7% on
40,343 decisions against 73.8%, and a LoRA adapter 70.1% (Appendix D.4). On a fixed screen of 2,000 unsure 2025 rows, every reader,
vote, retrieval setting and prompt variant changed more right answers to wrong than the reverse (24.78-31.40% of decisive changes
right), and fine-tuned adapters closed at most 17 rows more than the base model and gave no graded confidence to combine with the
system's (Appendix D.6). Claude Opus 5.5, reading the same text on 800 2026 CVEs, trailed the served output on every hard metric on
both sides of its training cutoff.

![Figure 10. The reader test.](../results/writeup-figures/fig_reader_test.svg)

*Figure 10. Left: each reader's agreement with the panel reads on the 294 metrics, against the always-silent baseline. Right: how each
reader is wrong: stating a value where the panel reads found the text silent, or staying silent where they found a value.*

### 9.3 Whether a rule or NVD's own questions supply it
Where FIRST's clear rules fire, NVD agrees 95-99%, but the encoder already gets those rows right: at most 240 2025-scored CVEs could
change. Forcing FIRST's worst-case default on disputed metrics lowers pick exact from 68.87% to 58.00%; through 2025 NVD took the
higher-scoring value on only 37-64% of disputes per metric. NVD's own CVMAP questions, asked of gpt-oss-20b, beat the majority answer
on CVMAP's contested rows but lowered served accuracy on every hard metric when applied to the unsure rows (PR 91.84% -> 86.51%)
(Appendix D.5).

### 9.4 Whether a cheap signal separates the calls
Ten signals, each with its test and null stated before it ran, were tried on the coin flips (Appendix D.7): NVD behavior tie-breaks,
product and assigner history, near-identical pairs, privilege and impact phrases, the CNA's own value, and removing one piece of text
at a time. The largest gain over the served output was +21 CVEs (C, 0.09 points); as reranker columns, no arm cleared 70 CVEs over both
the served output and a shuffled-column null. Where the CNA's value differs from the encoder's on an unsure row, NVD sides with the
encoder on 60.97-68.03% of rows per hard metric on the 2025-scored CVEs.

### 9.5 What the attempts say together
Every route converges on the same place. The text is silent on roughly a third of the disputed metrics (9.1); the readers that can
tell silence from evidence (the Claude readers) side with the system about as often as with NVD and trail the served output on the hard
four (9.2); the readers that cannot score within a point of, or below, always-silent; rules from the written standard move agreement with NVD down,
because NVD did not follow the worst case through 2025 (9.3); and no cheap signal, nor the CNA's own value, nor removing pieces of text,
separates the coin flips better than the system's own lean (9.4). On coin flips the reference text does not hold the deciding fact often
enough for any reader or signal tried here to beat the system. The measurements are consistent with those rows
being decided by a convention applied where the text is silent, and section 8.2 shows that convention moving. If so, the remaining
error is learned from labels of the era one wants to match, not from a better reading of the text. This rests on model readings of the
text (section 10.3).

### 9.6 Against published work
Marchiori et al. (2025) find LLMs below embedding classifiers on PR (0.48 against 0.73); Allodi et al. (2018) find professionals scoring
from the description about 46-55% right on the hard four; here the open-weight readers score 32.99-50.68% on a reader test whose key
was made by Claude readings, on which the Claude readers score 73.47-80.61%. AutoCVSS (Sanvito et al. 2025) raises GPT-4o from 0.757 to 0.915 mean per-metric accuracy with 24
retrieved examples on a stratified (not temporal) split over all eight metrics, and Liu et al. (2021) find semantically similar examples
beat random ones; on the hard rows here, neighbors give no gain beyond two because their majority sides with the served wrong value.
Sclar et al. (2024) report up to 76 points from formatting alone; here, prompt variants spanned 2.25 points. The adapters are LoRA (Hu
et al. 2021); the rejection-sampling adapter follows STaR (Zelikman et al. 2022) and RFT (Yuan et al. 2023), which report gains on math
and commonsense QA; here it closed 17 rows more than the base model on 2026 and the same number on 2025. Removing one input piece at a
time is Zeiler and Fergus's (2014) occlusion analysis applied to sentences.

## 10. Discussion

**In brief.** The whole-vector target is not met; the per-metric result is the one to use, with each user able to set their own line
from the released confidences.

### 10.1 Against the targets
The whole-vector target (70% answered at 95%) is not reached in any population: 37.25% in sample, 50.72% with the lines set one year
back, 24.40% on 2026. The per-metric target is reached for AV, AC, UI and S in every population, and for the hard four on training and 2025-scored CVEs
(78.54-95.41% answered, all at or above 95%) but not on 2026 (77.60-89.68% at 92.47-94.94%). Two things follow for how the result is
best reported. The per-metric read is the more honest one, because it does not compound eight decisions into one and because it shows
where the system is and is not usable: a consumer who needs AV, AC, UI and S can have them for nearly every CVE at 95% or better in
every year measured, and a consumer who needs the score needs the hard four. And the risk-coverage curve (section 7.3) carries more
information than any single line: a reader who can accept 90% rather than 95% on the whole vector gets 57.88% of training CVEs and
71.65% of 2025-scored CVEs instead of 40.14% and 54.42%, and on 2026 28.98% instead of 6.35%. Publishing the curve, with the per-metric
lines as the recommended operating points, reports the same results in a different order from the one the targets were set in.
No single bar is imposed: the released per-CVE confidences let a user set their own line at the accuracy their use can bear (section
7.3 gives coverage from 85% to 99%). The suggested operating point is the per-metric 95% line, with the whole-vector line as the
secondary read.

### 10.2 Against published work
Per metric, the encoder is ahead of every located published predictor on every metric, by 13-24 points on the hard four against the
two description-only methods, with the caveat that label sources and years differ (section 6.3). The gap is largest exactly where
reference text contributes most, which is the study's main methodological claim: fetched, cleaned, per-CVE attributed reference text is
worth more than any model change tried. No published CVSS predictor reports exact-vector accuracy against NVD or coverage at a fixed
accuracy, so the selective-prediction results have no direct comparison. NVD's inconsistency has been measured several ways before:
Zhang et al. 2023 (4.4% of entries with identical descriptions scored differently); Wunder et al. 2024 (68% of human raters change
their own rating on re-scoring); Walkowski et al. 2026 (NVD and CNA disagree on 34.1% of dual-assessed CVEs); Zhang, Massacci and Zhang
2026 (73% of CNAs diverge from NVD on at least one metric at the median). The identical-text figure here (19.3% of pairs disagree) is
higher than Zhang et al.'s because it counts pairs over the full v3.1 history rather than entries. Beyond FIRST's definitions, the only
per-CVE adjudication of PR and C/I/A is NVD's own CVMAP reasons; FIRST's "reasonable worst case" rule is scoped to libraries. NVD's own
CNA acceptance bar is 95% per-metric agreement over 40 CVEs; the served vector clears it on AV, AC, UI and S in every population over all
CVEs, and on every metric among the CVEs it answers on training and 2025-scored CVEs. Selective prediction has no cybersecurity-specific
prior art found; the risk-coverage curve (Geifman and El-Yaniv 2017) is the evaluation form used here. The reranker's parts come from
general machine learning and each was set against its source: LightGBM (Ke et al. 2017) with lambdarank (Burges 2010); stacked
generalization on out-of-fold predictions (Wolpert 1992; Ting and Witten 1999, who find class probabilities the better second-level
input); mixture of experts with hard routing (Jacobs et al. 1991; the learned gate of that design was tried and was worse); isotonic
calibration (Niculescu-Mizil and Caruana 2005, whose warning about overfitting with little data is why small segments fall back to their
family). Dataset cartography follows Swayamdipta et al. (2020). No published counterpart was found for the cross-fit used to train the
reranker on out-of-fold encoder output, or for recency-weighted loss on NVD labels.

### 10.3 Limits
- **NVD is the target, including its noise.** A value equal to NVD's counts as right whatever the text supports. The panel reads
  (section 9.1) found the text backing the system more often than NVD on wrong picks; the accuracy figures are agreement with NVD, not
  with the text.
- **Every reading of the text in section 9 is a model reading.** The panel reads, the reader-test key and the scale reads were made by
  Claude models; no human read of any row exists. Findings about where the text is silent or which side it supports are findings about
  what those readers found.
- **The 2026 result is one shot.** The result of record was measured once; the later rows in section 8.1 were measured after seeing it
  and are labeled. The per-metric replacement cutoff (0.7) was chosen after seeing 2025 and 2026 results.
- **The training lines are in sample, and the out-of-time check covers the lines only.** The check of section 7.2 refits the
  thresholds without 2025 labels on models that were trained with them; it says the thresholds transfer, not that the models do. The
  in-sample answered share is the share the method claims on data it has seen; 2026 is the one test of the whole method.
- **p_exact is over-confident out of era**, by 1.31-7.18 points per decile on 2026. A consumer who uses p_exact on new CVEs should
  expect that bias until the lines are refit on new-era labels.
- **Old CVEs have little text.** Reference coverage before 2019 is 37.3%, and the whole-corpus run (section 11) answers those CVEs
  less often. No accuracy can be measured for CVEs NVD never scored.
- **Seed noise is about the size of most variant differences**: +0.48 points of exact vector and -1.74 points of answered share for one
  seed change of the encoder; one seed pair was measured, not a sweep. Variants inside that band were not adopted, and some may be real.
- **The reference corpus is not the whole web.** 627 labeled CVEs have VulDB or HackerOne as their only source; 3,136 CVEs whose text
  was a fetch failure still have none.

## 11. Scoring the rest of NVD

**In brief.** The system answers each metric for 86.62-99.84% of the 225,356 CVEs NVD has not scored and the whole vector for 37.65%;
their accuracy cannot be measured.

The current system was run over every CVE in the 2026-09-26 pull without an NVD v3.1 vector: 225,356 CVEs (119,233 from 2019 on,
106,123 earlier), with the CNA vector as of the pull.
- Whole vector answered: 37.65%; mean p_exact 72.04%.
- Per metric answered: AV 97.77%, AC 99.84%, PR 86.62%, UI 97.72%, S 99.82%, C 89.50%, I 92.18%, A 93.33%.
- The 41,536 CVEs NVD scored only in v3.0 allow a check against NVD's v3.0 vector: exact 56.38%; whole vector answered 22.84% at 80.96%.
  Per metric, accuracy on all / answered / accuracy on answered: AV 90.17 / 94.08 / 91.98, AC 93.52 / 99.77 / 93.60, PR 86.55 / 80.87 /
  92.87, UI 90.02 / 96.74 / 90.81, S 96.99 / 99.68 / 97.15, C 89.29 / 87.35 / 93.49, I 89.66 / 90.36 / 93.34, A 90.73 / 91.21 / 93.88. v3.1
  changed the guidance for several metrics without changing the value set, and these CVEs are old, so this is a lower bound on
  agreement rather than a measurement of it.
- By publication year (Figure 11): the whole vector is answered for 21-36% of CVEs published through 2019, 69-82% of the few thousand
  published 2020-2023, and 41-50% of the 2024-2026 backlog, which holds 105,987 of the 225,356 CVEs. The shape follows reference
  coverage and era: old CVEs have little text, and the 2024-2026 backlog is scored under the practice the lines were set on.
- Accuracy on the rest cannot be measured. The encoder pass over 240,189 CVEs took 70.6 minutes on two RTX 5070 Ti cards in bf16; bf16
  and fp32 scoring give the same 2026 confidence counts.

![Figure 11. CVEs without an NVD v3.1 vector, answered by publication year.](../results/writeup-figures/fig_unscored.svg)

*Figure 11. Left: whole-vector answered share and mean p_exact by publication year, with the CVE count of each group above the bars.
Right: per-metric answered share for the hard four. No accuracy is available for these CVEs.*

## 12. Process and reproducibility

**In brief.** The reranker is deterministic, every stage is cached, and every result was rebuilt item for item from the repository.

### 12.1 Process
- Every run writes a manifest, logs, per-CVE predictions and a summary; metrics are computed afterwards by scripts, not read off training
  logs. Predictions on training CVEs are kept for every run. Every encoder run is launched from a config that records the code commit,
  the container image digest, the data files and every setting, and writes the GPU and CPU metrics for its time window.
- Checks before the first real encoder run: three attention implementations compared on memory, speed and outputs (SDPA,
  FlashAttention-4 and flex attention: 10.13 / 10.11 / 10.37 GiB at 32 x 128 tokens, 0.167 / 0.165 / 0.338 s per step, pooled-vector
  cosine >= 0.9985 against SDPA); the two-card batch path (gradients within 2.4x the bf16 rounding floor of a one-card computation of the
  same 32 CVEs); an end-to-end queue test of all three bake-off encoders; an fp32 determinism check (0 of 2,000 validation CVEs changed
  between batch sizes); and four harness speed-ups, each checked for identical output.
- Encoder checkpoints are chosen by bf16 score and the kept checkpoint is rescored in fp32 for the reported number.
- Each result records the hash of the script that produced it. In this repository 7 of the 36 recorded script hashes match a
  committed script and 29 are earlier versions that are not published; results/script-hashes/manifest.tsv lists each one.
- The 2026 set was never trained on. Its one-time score is the result of record; later 2026 scoring is labeled where it appears.
- Paid model calls were limited to small reader tests and reads; encoder training and scoring ran on two local RTX 5070 Ti cards.
- Fetched reference data and descriptions live outside the repository in one data store; derived inputs are pinned by hash. The
  released corpus (text where licensed, pointers otherwise) is part of the release files.

### 12.2 The rebuild proof, in brief
Every result can be rebuilt from the repository by three chains: corpus consolidation and the teacher store, the final section token
cache, and the final reranker. Each chain was accepted only after three checks: a structure check (0 violations), an item-by-item
comparison of its outputs against the earlier working build (every compared item identical apart from two accepted record fields), and
a timing check (no production stage slower). The reranker's determinism checks and the full rebuild record are in Appendix E.

## 13. Open questions

- CVSS metric tables written out in words inside reference text pass the encoder input's leak check, which matches vector strings only;
  seen in 220 of 8,867 logic-flaw CVEs. Not yet counted across the corpus or compared with NVD's vectors.
- Taking the confidence model's top candidate instead of the ranking model's pick raised 2026 pick exact from 59.15% to 59.87%; its lines
  and answered share were not recomputed.
- NVD scored 1,636 CVEs after the 2026-09-26 pull (counted 2026-11-21): 571 of the 225,356 the pull left unscored and 1,065
  published after it. They are an unused fresh check.
- The Walkowski et al. 2026 full text (paywalled; abstract and dataset cached) and the Airey thesis (cached, unread). Common Crawl as a
  reference route was not run.

## Appendix A. Run histories

### A.1 Encoder runs
Exact-vector figures compare only within the same validation set.

| Date | Runs | What changed | Validation set | Exact vector | Through the reranker, answered |
|---|---|---|---|---|---|
| 2026-09-26/27 | 13 (0.65-2.71 h each) | Bake-off: ModernBERT-large, NeoBERT, Ettin-1B on their authors' learning rates; description only, 4,096 tokens, 3 epochs | 16,763 | 60.12-62.87% best per run | 37.1% / 34.6% / 36.0% (2025 H2) |
| 2026-09-28 | 1 (2.64 h) | Reference sections added; 8,192 tokens; two cards; 1 epoch | 23,204 | 65.94% | 42.97% |
| 2026-09-28 | 1 (6.68 h) | Same, 3 epochs | 23,204 | 64.42% (overfits) | - |
| 2026-10-01 | 1 (2.29 h) | v2: relabeled labels, cleaned sections, recency weights (2-year half-life), CNA line | 23,204 | 66.83% | 43.57% |
| 2026-10-06 | 1 (2.68 h) | Metadata line and a whole-vector head | 23,204 | 65.57% | 43.09% |
| 2026-10-07 | 5 (1.43-1.52 h) + fp32 rescores | v2 cross-fit: five fold models over the training CVEs, so the reranker trains on out-of-fold predictions | 23,204 / own held-out fold | 65.92-67.33% / 60.76-63.49% | 28.07% over all 138,785 |
| 2026-10-08/09 | 4 (0.90-2.54 h) | 2025 first half added: top-up from v2 / full retrain / full retrain on refetched sections / full retrain, second seed | 12,477 (2025 H2) | 66.42% / 65.94% / 66.22% / 66.39% | 36.72% / 37.96% / 36.32% / 36.22% (v2: 35.12%) |
| 2026-10-14/15 | 5 folds (2.42-2.55 h) + 1 full model (3.16 h) | Gold: the full corpus, sections packed with source labels, 5.4-year recency half-life, everything scored through 2025 in training | out of fold, 138,785 | 65.07% | 34.11% |
| 2026-10-23/24 | 3 (2.52 h each) | Weight decay at intended strength; learning rate 3e-5; learning rate 8e-5 (fold 0) | fold 0, 27,757 | section 5.2 | - |

By 2026-10-10 the study had run 43 encoder jobs: 26 training runs (46.84 wall-hours), 11 smoke and test runs (0.41 h), 6 score-only
runs (0.23 h). The gold run added 15.66 hours (five folds, 44,992.9 s, and the full model, 11,386.9 s) and the 2026-10-23/24 checks
7.56 hours. The gold encoder's inputs: 1,079,072 reference sections (881,576 distinct texts, 433.35 million tokens; 30 texts longer
than the window), packed per CVE with near-duplicate sections removed and each section labeled with its source; the CNA vector as of
NVD's first scoring; the description. On the 2026 test set, the full model against fold model 0 (80% of the training data): net CVEs AV
+29, AC +35, PR -21, UI -15, S -13, C +41, I +111, A +53. Other measured and unadopted encoder-side items: v2 rescored on the fully
cleaned corpus view, 66.86% -> 66.62% exact. The remaining untried items (domain MLM pretraining, metric weighting, rare-value
weighting, fp32 training, label smoothing, layer-wise learning-rate decay, weight averaging) were judged likely to land inside seed
noise and left for a possible future version.

### A.2 Reranker history, by validation population
Compare within a table, not across.

**On the 23,204 2025-scored CVEs, v1 or v2 encoder (2026-10-06/07):**

| Date | Change | Result | Kept |
|---|---|---|---|
| 2026-10-06 | First reranker, its 95% line set on other folds (an honest line; an earlier figure had set the line on the same CVEs) | 72.5% exact, 39.7% answered (encoder alone 27.1%) | base |
| 2026-10-06 | LightGBM binary model as picker / LightGBM ranking model / ranking model picks and binary model gives confidence | 72.9% / 41.2%; 73.4% exact but ranking scores do not compare across CVEs; 73.4% / 41.3% | hybrid kept |
| 2026-10-06 | Wider candidate lists (any value; 32 or 64 vectors; NVD's vector reached 96.3% / 97.8% of the time instead of 91.4%) | no better picks, lower coverage | no |
| 2026-10-06 | Columns: description-embedding neighbors, same-assigner and same-CWE embedding neighbors, same-assigner TF-IDF neighbors; recent family conventions | neighbors no gain; recent conventions gain | conventions kept |
| 2026-10-06 | Nested tuning of 13 settings, chosen per fold on inner folds; second-stage confidence model | 74.0% / 43.6%; the confidence model no gain (39.1%) | one setting kept |
| 2026-10-06 | Approved configuration (v1 encoder) | 74.1% exact, 42.9% answered at a realized 95.6% | yes |
| 2026-10-06/07 | Same reranker on each encoder: v1 / v2 / metadata-line encoder | 42.97% / 43.57% / 43.09% answered | v2 |
| 2026-10-07 | Training the reranker on the v2 cross-fit's held-out training CVEs as well as 2025 | 41.91%; averaging the five fold models as input 44.01% | cross-fit kept for scale |
| 2026-10-07 | Sibling CVEs, agreement of eight encoder views, per-assigner calibration, vector-combination prior, top-two separation, weighted confidence | 43.58% / every combination lower / +0.26 realized lower / 43.16% / 45.01% vs 45.99% / 42.80% | none |

**On all 138,785 training CVEs out of fold, v2 cross-fit encoder (2026-10-09 to 10-12):**

| Date | Change | Result | Kept |
|---|---|---|---|
| 2026-10-09 | All-years scoreboard over the 138,785 cross-fit CVEs, one pooled line | 28.07% at 95.09%; the pooled line holds overall but not in 2016-2022 (89.9-94.2%) | base |
| 2026-10-09 | Recent-practice and CNA-acceptance columns; head-to-head columns | 29.41% at 95.21% (+1.34 answered, +0.54 exact); 29.46% | first kept |
| 2026-10-09/10 | Experts by assigner: 5 families, then 28 + residual, with per-family lines; kernel bug-class columns | 30.83% / 32.78% / 32.90% | yes |
| 2026-10-10 | A learned gate over experts; a correctness model stacked on top | 32.12%; 33.30% | no |
| 2026-10-10 | Lines per family x era, falling back to the family / to the era | 33.05% at 94.85% (weighted spread across segments 1.30 points) / 34.29% at 94.56% (spread 2.13, 16 segments under 90%) | family fallback |
| 2026-10-12 | Determinism (Appendix E.1); ranking objective, monotone constraints, DART and recency-decay variants on a reduced test set | variants all inside seed spread | determinism kept |

**On all 138,785 training CVEs out of fold, gold encoder (2026-10-15 on):**

| Date | Change | Result | Kept |
|---|---|---|---|
| 2026-10-15 | Refit on the gold encoder | 34.11% at 94.88%, pick exact 69.92% | yes |
| 2026-10-16 | Recent windows (section 5.3); fit-once / score-many path | training rows unchanged; 2026 pick exact 58.88% -> 59.15% | yes |
| 2026-10-17 | 48-run settings screen; column diagnostics | best +0.53 points exact; 88 columns carry nothing | no change |
| 2026-10-18 | Per-metric reranker and per-metric replacement at 0.7 | 2025-scored +259 / -194 CVEs exact | yes |
| 2026-10-18 | Per-metric outputs stacked into the whole-vector tables; tree counts 600-800 and per family; trimming 71 columns; averaging two seeds | inside noise / 800 kept / dropped / set aside / not pursued | no |
| 2026-10-19 | A per-metric version of the full reranker, with pairwise metric terms | below served output (2025-scored PR -97) | no |
| 2026-10-24 | Ten coin-flip columns in that version; the same as inputs to the per-metric reranker, one group at a time | all ten vs none PR -15, C -68, I -32, A -98; no group cleared 70 CVEs over served and over a shuffled control | no |
| 2026-10-25 | Ranking label 0-8 matching metrics instead of exact match | out of fold AV +109, AC +9, PR +77, UI +15, S +52, C +59, I +215, A +178 CVEs | yes |
| 2026-10-25 | Per-metric reranker settings search and learning curves; whole-vector learning curve | 800 trees within 0.06 points of the best tree count on every metric; best settings within 0.07 points | no change |
| 2026-10-25 | Composed confidence and calibrated p_exact (section 7); recency weighting of the per-metric reranker (2-year half-life) | 37.25% answered at 95.06% out of fold; recency: 2026 whole vector 26.19% vs 26.58% answered | composed kept; recency off |

### A.3 Reranker items tried and not kept, in detail
- Stacking the per-metric reranker's outputs as columns in the whole-vector reranker: 2025-scored +420 / -454 CVEs exact, 2026 +453 / -420.
- The 48-run screen varied the candidate cutoff, list length, neighbor count, minimum family size, label scheme and others: main effects on
  pick exact candidate cutoff 0.02 +0.29, 20 neighbors +0.06, list of 64 +0.02, label variants -0.45 and -0.57; best variant +0.53.
- The per-metric reranker as the vector picker: exact against the whole-vector reranker, 2025 +822 / -1,094, 2026 +818 / -938.
- The per-metric version of the full reranker: it beat the encoder's top value on the hard four but not the served output (2025-scored
  PR -97 CVEs); its pairwise step was worse (PR -80, A -103).
- Two-seed averaging: out of fold +1,241 / -1,055 CVEs exact, 2025-scored +183 / -161; not pursued, since it doubles every fit.
- Taking the confidence model's top candidate instead of the ranking model's pick: 2026 pick exact 59.15% -> 59.87%; lines not recomputed
  (section 13).

### A.4 Reranker speed and packaging
The reranker is CPU only and was rerun many times, so its runtime was driven down and every speed change proven output-identical: nested
evaluation deduplicated (25 to 15 fits per fold) and parallelized, 591 s -> 145 s, byte-identical output; the full pipeline on 2026-10-15
took 64 min 37 s alongside a training run, the 2026-10-18 rebuild 1,484 s, and with every stage cached a rerun takes 7 s; the per-metric
reranker 947 s -> 404 s with pinned fit workers, identical output; CPU pinning per L3 cache domain on fold 0's expert fits 259.19 s ->
226.87 s. Packaged into one module set (Appendix E.2): 21 files, 2,879 lines, nothing outside the repository; pipeline 1,232 s cold, scoring 48.78 s, scoring-model refit 276.43 s, per-metric reranker
376.58 s, confidence lines 5.27 s.

### A.5 How the encoder and the reranker got here
**Encoder.** The encoder went through a three-model bake-off on descriptions only (ModernBERT-large, NeoBERT, Ettin-1B:
60.12-62.87% exact, within a few points of each other), the addition of reference sections (65.94%), relabeling, cleaning, recency
weights and the CNA line (v2: 66.83%), the cross-fit, a half-year top-up, and the final run (named "gold" in the repository) on the full corpus with
source-labeled packing. The run history with validation sets and times is Appendix A.1. By 2026-10-10 the study had run 43 encoder
jobs; the final run added 15.66 hours and the checks after it 7.56. Two things from that history shape how the rest is read: a full
retrain with only the seed changed moved exact vector by +0.48 points and answered through the reranker by -1.74, which is the size of
most differences between variants, so variants inside that band were not adopted; and three epochs overfit (64.42% against 65.94% for
one), so every run is one epoch.

**Other encoder-side tests**, each measured and not adopted: a reader trained only on the disputed metric (67.91%, equal to the
encoder); each reference source scored on its own as extra reranker columns (answered 29.98% -> 30.37% on the MITRE and WordPress families, mean of three seeds, against a seed
spread of 1.2 points); joint heads for C/I/A and PR/UI (+0.48 points exact against a +6 bar); a nonlinear head on the frozen fold-model
vectors (PR +213, C +119, I +212, A +162 CVEs through the full output path, not adopted because serving it needs five encoder passes
per CVE instead of one, for 0.09-0.15 points on the hard four).

**Reranker.** The reranker's history (Appendix A.2) is a sequence of measured additions over three weeks: an honest line set on
other folds (39.7% answered on 2025-scored CVEs, where the encoder alone gave 27.1%), the ranking-plus-binary pairing, recent-practice
and CNA-acceptance columns, family experts (28.07% -> 32.90% answered over all training CVEs), lines per family and era, the refit on the final encoder,
recent windows, the per-metric reranker, the graded label and the composed confidence (37.25%). The things tried and not kept are as
informative as the things kept: a learned gate over experts, a correctness model stacked on top, stacking the per-metric outputs into
the whole-vector tables, a 48-setting screen, two-seed averaging and more are each inside the seed spread or worse (Appendix A.2 and
A.3). Column diagnostics explain part of why: on misses where NVD's vector is among the candidates, almost every column scores the wrong
pick higher than NVD's (AUC 0.21-0.37 on H-vs-N pairs), so adding more of the same kind of column cannot fix those misses, and 88 of
the 134 columns carry nothing (dropping them: +0.01 points, fit time -31%).

## Appendix B. The reference corpus in detail

### B.1 Fetch rounds
| Round | What was fetched | Result |
|---|---|---|
| 1. First fetch, 2026-09-26/27 | Plan: 34,922 CVEs, 97,694 unique URLs routed by host: Linux kernel commits from one local clone of linux-stable (32,145 URLs), GitHub advisories from the advisory database (6,028), other GitHub URLs through the API (9,787), everything else by a rate-limited web fetch (31,747); 17,987 skipped (aggregators and scoring sites) | 77.78% of the 115,581 CVEs scored through 2024 had at least one reference section |
| 2. Parse fixes and API pulls, 2026-10-08 | Red Hat and SUSE Bugzilla through their APIs, PyPI and GitHub default-branch files, JavaScript-rendered vendor bulletins; shared pages split into per-CVE blocks (25,348 sections recovered that way) | 84.01% with a section; tiers none 20,190 / shared only 8,410 / thin 11,595 / substantial 114,422. Of the 20,190 with none: fetched but no usable section 9,532, fetches failed 8,917, never fetched 1,741 |
| 3. Refetch, 2026-10-08/09 | Every failed URL of the none, shared-only and thin tiers (11,456) plus 4,169 stored pages that were empty or JavaScript/sign-in shells: 15,625 URLs, three lanes | Web lane, 9,971 URLs: usable 2,254 (+389 weak), 404 4,953, 403 1,060, DNS 494, refused 185, timeout 119, 429 98. Sandboxed browser, 6,528 attempts: 3,170 URLs usable. Wayback: 1,062 usable of the first 1,481 before archive.org throttled |
| 4. Closeout, 2026-10-10/11 | Labeled CVEs: 16,479 URLs over 15,426 CVEs (after dropping 1,694 already fetched, 4,289 covered by bulk sources, 110 on excluded hosts). The 108,742 CVEs NVD never enriched (219,631 URLs; 21,830 after the same drops). Patchstack through a paced browser lane; WordPress plugin code through the plugin SVN repository; pages that never name their CVE attributed by matching vendor IDs; Microsoft advisories from the CVRF month documents | Patchstack: 4,653 labeled and 13,381 of 13,382 backlog pages. SVN: 23,653 sections over 9,617 CVEs. Attribution: 304 of 369 Samsung and 85 of 85 VDE CVEs. Microsoft: 3,616 of 3,679 CVEs have CVRF text. Tiers none 11,081 / shared only 9,235 / thin 13,010 / substantial 121,291 |
| 5. Older CVEs, 2026-10-11/12 | The 116,614 CVEs NVD scored only in v2 or v3.0 (361,179 URLs): a cut of at most two URLs per CVE from hosts with at least 50% usable yield, securityfocus.com and exploit-db.com excluded: 56,743 URLs covering 72,182 CVEs | Stopped at 55,798 URLs (the 945 left were all www.ubuntu.com, timing out at the time): 43,878 documents (1,664 weak) |
| Retry and Wayback completion, to 2026-10-13 | One retry of URLs that had failed transiently (818); the Wayback lane of round 3 run to the end | Retry: 27 of 811 recovered. Wayback: 6,466 captures of the page itself |

### B.2 How fetching was done, and what was excluded
- One polite attempt per URL per pass: at most one request per host every 2 seconds on the web lane, three passes on retryable errors,
  and the exact failure class recorded for every URL. A URL moves to the browser lane only on a JavaScript shell or a block, and to the
  Wayback lane only after every live route failed.
- The browser lane runs Chromium in sandboxed containers (seccomp profile and AppArmor, unprivileged user namespace), rounds of eight
  containers, four pages per container, two per host. No challenge solving and no bot-protection bypass.
- Wayback: the capture closest to the CVE's NVD publication date, raw content, about one request every 10 seconds with growing pauses
  on refusals.
- Pace was measured, not guessed: Patchstack served 60 of 60 pages at one request per 6 seconds and returned CloudFront 403s after
  26-27 pages at 3 and 2 seconds; the paced lane was set from that test. Every lane resumes from its own index file.
- Excluded: VulDB (paywalled; its pages return 403 to both lanes and do not name the CVE) and HackerOne (challenge pages), the only
  source for 627 labeled CVEs (VulDB 451, HackerOne 175, both 1); Packet Storm (terms forbid automated access; Wayback only); SAP's
  support portal; CVE record sites (they echo the label); securityfocus.com (echoes the NVD record); exploit-db.com pages (covered by the
  repository snapshot). Microsoft's advisory pages render only in a browser; the same text is in the CVRF documents. Wordfence and
  openSUSE list pages are covered by bulk sources for 2,590 of 2,590 and 2,235 of 2,322 of the CVEs that cite them.
- Measured dead ends: Common Crawl (11 sample URLs, one with a usable capture, index errors on most queries; a paced reader stopped
  itself after three slow-down responses within an hour, 24 of 300 index files into one crawl), Software Heritage (13 of 25 sampled
  repositories archived, no page recovered).
- Unrecovered: of the 15,625 refetch URLs, 5,223 over 6,535 CVEs were still unrecovered on 2026-10-11. Last live failure: page gone
  (404/410) 2,554; browser reached the page but it held nothing usable 555; bot challenge 388; DNS 353; blocked (401/403) 255; transient
  network 253; browser page empty 205; render error page 148; render too thin 134; server error 96.

### B.3 Section builder and cleaner, by revision
Builder attribution forms: *single* (the page names no CVE, or only this one; the whole cleaned page is used); *multi* (the page names
other CVEs; this CVE's blocks are used up to the next CVE's, header or footer layout chosen per page); *shared_attributed* (the page
names no CVE but is cited by several; the whole page under a "[Shared reference: ...]" header); *table_row* (the column headers plus
this CVE's row); *not_found* (the CVE is cited but not named on a multi-CVE page; skipped). Sections are capped at 8,000 characters for
single and 6,000 for multi. Revisions: rev 3 marked list-only mentions as shared; rev 4 ranked mention blocks by how much of their text
is the CVE's own; rev 5 folded in Microsoft's CVRF advisories; rev 6 attached a page to every CVE that cites it; rev 7 folded in the bulk
per-CVE sources; rev 10 (2026-10-08) normalized odd CVE-id spellings before matching and added shared_attributed and table_row in place
of skipping pages it could not attribute.

| Builder output | 2026-10-08 (rev 10) | 2026-10-13 (gold input) |
|---|---|---|
| Documents | 371,496 | 446,580 |
| Sections: single | 849,674 | 914,229 |
| Sections: multi | 130,919 | 175,664 |
| Sections: shared_attributed | 61,670 | 79,253 |
| Sections: list-only (shared) | 26,047 | 30,279 |
| Sections: table_row | 3,149 | 3,733 |
| Skipped, CVE not found on a multi-CVE page | 12,201 | 15,508 |
| Empty after the builder | 43,361 | 30,790 |
| Boilerplate blocks dropped | 6,429,969 | 7,308,554 |
| Blocks changed by the CVSS scrub | 216,779 | 310,472 |
| Leak cells dropped | 1,096,959 | 1,466,087 |

Cleaner revisions: rev 2 (2026-10-08) dropped only text with no vulnerability information (page-UI lines, CVSS explainer lines,
cookie-consent lines, recurring long lines; the CVE record keeps only its Weakness and Affected lines; a section is dropped when its
identical text recurs across many CVEs or too little is left); rev 3 (2026-10-09) kept and flagged repeated text with vulnerability
vocabulary; rev 4 (2026-10-09) dropped web shells (1,052 sections over 564 CVEs with an NVD vector, measured before adoption). Each
revision is a separate file, and the earlier one is left unchanged.

| Cleaner | Rev 2 on the 10-08 sections | Rev 4 on the 10-10 rebuild | Rev 4 on the 10-13 rebuild (gold) |
|---|---|---|---|
| Sections in | 1,081,275 | 1,116,977 | 1,203,158 |
| Kept unchanged | 510,747 | 530,950 | 577,062 |
| Kept, lines stripped | 166,517 | 187,820 | 226,018 |
| CVE record rewritten | 245,548 | 245,548 | 245,548 |
| (of the kept: shared-text flag) | - | 9,594 | 11,095 |
| Dropped: CVE record empty | 134,580 | 134,580 | 134,580 |
| Dropped: other, empty | 616 | 705 | 1,164 |
| Dropped: shared, no vulnerability words | 9,188 | 10,832 | 11,192 |
| Dropped: shared page | 14,079 | 5,331 | 6,250 |
| Dropped: shell page | - | 1,211 | 1,344 |
| Characters out | 1,354,653,529 | 1,436,387,798 | 1,595,194,310 |

Audit of the three cleaned files (2026-10-10): 0 sections printed a CVSS v2 or v3 vector in any version; 53, 53 and 54 sections printed a
score phrase near "CVSS"; shell lines in 3,284, 2,393 and 3,323 sections; 232,562, 231,671 and 234,038 sections with no CVE and no
vulnerability vocabulary, of which CVE-record remainders (140,550) and kernel sections (36,119) make up most.

### B.4 Corpus chain timings
| Corpus chain stage | 2026-10-13, s | 2026-10-25, s |
|---|---|---|
| Parse | 47 | 33.22 |
| Merge | 426 | 88.14 |
| Section builder | 539 | 188.79 |
| Section cleaner | 1,163 | 110.58 |
| Tiers and outcomes | 413 | 17 |
| Total (chain log) | 2,588 | 441 |

## Appendix C. The teacher-training set (built, not used)

### C.1 Design and parts
Built from 2026-10-10 as a separate object: per-CVE evidence packets of the raw fetched text to be read by a strong model (the teacher),
which scores each CVE against FIRST's v3.1 rules, citing the rules it applies; a smaller model (the student) was to learn from those
cited records. The parts built: a FIRST catalog of 421 citable v3.1 units (specification definitions and value tables; user-guide
guidance, scope examples and glossary; 8 scoring rubric diagrams, transcribed by hand; 29 worked examples, whose 31 example vectors all
recompute to FIRST's printed scores); a record checker (quotes must sit at their offsets, cited rules must exist and fit the metric, and
the cited value definition must match the judgment); and the evidence build, masked view and layered store below.

The teacher pass was never run. Open-weight teachers were tried in part (Appendix D.2) and judged a dead end, and a paid teacher was cut
on cost. The masked view's text was used in two places: by the language-model reads of section 9, and to rescore the v2 encoder on the
2025-scored CVEs, where it moved exact from 66.86% to 66.62%.

**Evidence build v1 (2026-10-10, 1,379 s).** One packet per CVE, 398,385 in all: 115,581 training CVEs scored through 2024; 23,204
scored in 2025; 14,833 in the 2026 test; 999 in CTI-VSP; 243,768 without an NVD v3.1 vector. Documents: 389,348 reference documents,
plus bulk per-CVE records (CVE list 380,128; Red Hat VEX 68,607; SUSE CSAF 46,759; Wordfence 37,932; Microsoft 11,949). CVE record sites
are left out; documents tagged as not evidence: empty 8,341, bot wall 1,260, needs JavaScript 542, access denied 13. 44,564 reference
documents (11.45%) print a CVSS vector.

### C.2 The masked view
Requirements set 2026-10-10/11: mask every printed CVSS vector, the CNA's vector and CVSS scores; give teacher and student the same
masked text and keep the originals in the evidence store; clean for attribution, avoidable length, unusable references and incomplete
masking, reusing the builder and cleaner logic without the builder's scrub, token steps or caps; keep shared pages' shared summary; trim
code and diffs to what a reader needs; mask severity words in CVSS context and keep vendors' own impact ratings. Views v1-v3 masked
vectors and metric tables, then scores and lenient CVSS 4.0 vectors, then scores printed right after a vector, "CVSS 4.3"-style scores
and JSON baseScore fields.

The teacher cleaner (v4 to v8) works per document: boilerplate from a model built over the whole corpus (host furniture on at least
max(5, 30%) of a host's documents and under 80 characters, or on at least max(5, 80%) at any length; cross-site lines of 80 characters
or more on at least 500 documents across at least 3 hosts); page UI, explainers, cookie notices, package-file lists and checksum blocks
removed; code blocks with no CVE id and no vulnerability vocabulary removed on code views and commits, long diffs split into files and
hunks with asset files dropped and hunks kept when they name the CVE, carry its description terms or change security-relevant code,
source-file views reduced to blocks with a CVE id or vulnerability words plus one block either side; attribution as in the builder,
without caps, plus three rules (long changelogs keep only the lines naming the CVE or its description's version or identifier terms,
with context; multi-CVE pages whose entries cannot be separated are kept whole; write-up blocks headed by this CVE's table-row terms or
by two or more distinctive description terms are added); unusable documents dropped (redirected and shell pages; text under 40
characters besides CVE ids; pages whose CVE ids sit only in removed boilerplate; binary or garbled text; site-root pages and pages that
do not name the CVE and share no distinctive description term with it). Identical sections within a packet are kept once; no length
budget is applied. Before each full run the rules were reviewed on seeded 200-packet samples (three sets); from v7 on, each masker
change was also measured over the store's 12.0 million unique blocks before it ran (the severity-adjacent score rule masked 1,465 new
spans with 0 regressions on the 19,220 blocks it touched; the final masker changed 1,976 blocks).

| Teacher view | v4 | v5 | v6 | v7 | v8 |
|---|---|---|---|---|---|
| Added | Diff-hunk trim, loose vector forms, score and severity forms | Multi-CVE pages kept with ids, list trimming, more score forms | Diffs trimmed by file and hunk, asset files dropped, score columns | Severity-adjacent scores, version numbers no longer masked, orphan metric values, redirect rule | Remaining score forms, partial vectors |
| Clean run, s (46 workers) | 785 | 622 | 493 | 514 | 553 |
| Vector spans masked | 172,984 | 173,564 | 173,563 | 173,560 | 347,084 |
| Score spans masked | 290,623 | 308,128 | 370,113 | 439,680 | 440,650 |
| Severity spans masked | 157,768 | 161,535 | 161,535 | 199,291 | 199,291 |
| Table values masked | 107,944 | 107,944 | 107,944 | 130,918 | 130,918 |
| Audit, packets: any vector | 6 | 6 | 6 | 6 | 0 |
| Audit, packets: NVD's own score near a score word | 100 | 45 | 30 | 23 | 12 |
| (of them, training CVEs scored through 2024) | 74 | 31 | 17 | 10 | 6 |
| Audit, packets: number beside a masked vector | 5,818 | 4,988 | 4,973 | 5,046 | 5,018 |
| Audit, packets: number near a score word | 18,538 | 11,111 | 10,845 | 10,780 | 10,746 |
| Audit, packets: severity word near a score word | 15,495 | 14,727 | 14,737 | 14,599 | 14,599 |

The audit shares no code with the masker; its broad classes flag patterns, not confirmed prints, and it was made quieter after v4, so
v4's counts are not comparable with the later ones. In v8, all 12 NVD-score packets but one are version numbers equal to the score ("IBM
i 7.5", "Windows 8.1"); the one exception is a vendor's own rating. 43 packets keep metric-table labels whose values are masked.
Cleaning took the view from 17.41 billion to 10.57 billion characters (0.6068 of v3); the largest removals were code hunks with no
signal (6.17 billion characters), other CVEs' blocks on multi-CVE pages (2.20 billion), code (1.08 billion), boilerplate (0.16 billion)
and checksums (0.14 billion). In v8 the training packets total 1.27 billion characters, median 2,109 and 90th percentile 13,606; 111,435
of 115,581 fit within 32,000 characters. A GitHub raw-file fix (2026-10-12; a pattern with a doubled backslash meant
raw.githubusercontent.com pages never got the file-view filter) was confined to the 436 documents whose status it changes, changed 145
of them and 165 packets, none in the 2026 test, and made 0 differences outside them. An independent leak scan with fresh patterns
(2026-10-25) found 0 sections with any vector form, 0 with NVD's own vector, 0 with NVD's own score near a score word, and 3 sections,
all in CVEs without an NVD vector, with three or more metrics written out in words.

### C.3 The layered store and the speed work
From v8 on, the view is built in layers so a rule change reruns only the layers after it: a base layer (934,723 documents became 36.6
million block rows and 12.0 million unique blocks, with 0 hash collisions; offsets point into the original text; every 50th document
rebuilt byte-exact with 0 offset errors; block text 13.76 billion characters, 9.19 billion unique, of which Trac/SVN changesets alone
carry 9.96 billion); then clean (keyed by cleaner version), mask (cached per masker version), render (packet and section tables), audit
(cached per masked text) and inventory. The store built with the v8 cleaner and masker reproduced all 398,385 packet lines of view v8
byte-for-byte.

Every speed change was adopted only after its output was shown identical to the version before. The 2026-10-12 production rewrite took
the masker from 1,006 to 162 ns per character (all 1,106,836 texts re-masked with identical output) and the cleaner's rules gated with
every character-class shortcut checked on every Unicode code point (all 909,792 sections identical); RE2 (Cox 2010), at 2-3 ns per
character on long texts with rare matches against 28-31 for Python's engine but slower when matches are dense, is used only for
rare-match searches over long texts, through a translator that produces an exactly equivalent RE2 pattern or refuses (differential test
on 22,010 texts, identical spans for all seven pattern families). The 2026-10-24/25 work added a Parquet line store, gated builder
rules, the near-duplicate check on token windows and three Rust modules, first as patch layers and then, after that structure was
rejected, as one module per stage inside the repository (Appendix E.2). Teacher chain stage times, earlier -> 2026-10-25: evidence 1,379
-> 139.59 s; base 305 -> 38.30; index 14.1 -> 17.76; clean 134 -> 128.43; mask 87 -> 21.41; render 30 -> 27.35; audit 125 -> 38.19 (with
the strong leak-scan classes added); inventory 1 -> 1.14. The whole data-host build, both chains, takes 854 s.

## Appendix D. The remaining-error attempts in detail
The detail behind section 9.

### D.1 Where the deciding fact sits: reading the text with a model panel
Two reads of the reference text by panels of Claude model readers, blind to which vector was NVD's. These are model readings, not human
ones; "the text supports" in this section means a reader found a passage it quoted in support, and every quote was checked as an
exact substring of its packet.
- **Miss read.** 200 wrong picks, sampled from 44,391, were read twice (once openly, then blind), each read by 20 readers with 10
  packets each. Of 334 metrics where the pick differs from NVD, the text
  supports the pick on 101, NVD on 72, and neither on 3. It is silent on 118, 85 of which have references that could not be fetched. The
  two reads disagree on 40 (agreement 88.0%, kappa 0.82). The 294 metrics both reads agreed on became a standing reader test (Appendix D.2).
- **Band read.** The band is the wrong picks a 93% line would answer: 3,920 CVEs. 105 of its 445 blind batches were read: 872 CVEs,
  22.24% of the band. Per CVE, the text supports the pick on every differing metric for 413 (47.36%), NVD for 139, and is silent for
  264; 56 are mixed. Of the 531 answered at the 95% line: pick 263, NVD 85, silent 153, mixed 30.

On the wrong picks, then, the readers found text backing the system more often than NVD, and found it silent on about a third of the
disputed metrics. That sets the shape of everything that follows: a reader can only help on the rows where the text says something the system
missed, and those are a minority of the misses.

### D.2 Which models can read the text
Every candidate reader answered the same 200 blind packets, scored on the 294 metrics both panel reads agreed on.

| Reader | Right of 294 | Notes |
|---|---|---|
| Claude Opus 5.5 | 80.61% | 6 packets returned empty (content filter) |
| Claude Haiku 5.5 | 73.47% | On the 872 band-read CVEs, agrees with the band read on 72.07% of metrics |
| gpt-oss-120b, low reasoning | 50.68% | 18 replies did not parse |
| Nemotron 3.5 Lightning 30B-A3B | 45.92% | Thinking on; 20 replies hit the 16,384-token cap |
| Devstral-Small-2 24B | 41.16% | |
| gpt-oss-20b, low reasoning | 37.76% | |
| Granite 4 32B-A9B | 33.33% | |
| Qwen3-30B-A3B | 32.99% | |

Always answering "silent" scores 40.14% on this test.

The open-weight readers fall 22.79-47.62 points below the Claude readers, and three of them score below always-silent. The key was
made by Claude readings, so the two Claude scores are agreement within one model family, and the gap to the open-weight readers is
inflated by an amount this test cannot measure; the test is a screen for whether a reader can do the job the panel did, not a
benchmark of reading accuracy. The failure mode is specific: gpt-oss, Devstral, Granite and Qwen state a value where the key is silent on 58-115 of 118 metrics, against 5 for Opus and
21 for Haiku; Nemotron is the reverse, silent on 90 metrics where the key states a value. A reader that cannot tell silence from
evidence cannot be used as an adjudicator, since the rows that need adjudicating are the silent ones. Serving gpt-oss-120b with its own
chat template and rescoring (52.04% blind at low reasoning; 51.36% at low and 52.38% at high when told NVD's vector and asked whether
the text supports it) did not change this, and high reasoning took 12,271 s against 2,963 s. A ModernBERT-large verifier trained on the
panel reads to answer "does this text support this value" (718 CVEs, 2,074 labeled outputs) scored 28.57-41.84% over eight runs, and
full-data runs no better than half-data runs, so the curve gives no case for buying more labels at this size.

### D.3 Reading at scale with Haiku
- **2025 wrong picks.** 6,664 wrong picks and 432 right-pick controls were read blind. The text supports the pick on 28.9% of the wrong
  picks, NVD on 17.6%, and is silent on 41.5%, with PR the most often silent. On 14.1% of the controls the text backs the runner-up.
  Resetting the line against the text-adjudicated reading gives 39.09% answered instead of 32.87%. This sizes how much of the gap is
  disagreement with NVD's label rather than model error; it is not a gain, because NVD stays the target. Refitting the confidence model
  on the relabeled targets gave 39.24% answered, 0.15 points more and inside the seed spread.
- **2026 wrong picks.** All 6,099 wrong picks plus 500 controls were read. Per CVE, over every metric where the pick differs, the text
  supports the pick on 1,446 CVEs (23.7%) and NVD on 1,293 (21.2%), is silent on 1,751 (28.7%), and is mixed on 1,609 (26.4%). The text
  backs the runner-up on 19.0% of controls.

The scale read agrees with the panel reads: silence is the largest class, and the text sides with the system about as often as with
NVD. Both are model readings; no human read of these rows exists.

### D.4 Language-model adjudicators on the encoder's open decisions
An "open decision" is a metric the encoder left undecided on a sampled CVE; both columns are accuracy on the same decisions.

| Attempt | Set | Language model | Encoder |
|---|---|---|---|
| Pilot: gpt-oss-20b / ministral-3-14b / phi-4, no probabilities in the prompt | 20 CVEs, 43 decisions | 69.8% / 48.8% / 58.1% | 53.5% |
| gpt-oss-20b at low / medium / high reasoning; phi-4 | 300 CVEs, about 630 decisions | 64.2% / 64.6% / 63.9%; 58.8% | 69.8% |
| Same, with the encoder's probabilities in the prompt | 300 CVEs | 63.3% / 66.9% / 65.8%; 63.1% | 69.7% |
| gpt-oss-20b, low, full pass (1.4 GPU hours) | 16,607 CVEs, 40,343 decisions | 64.7% | 73.8% |
| LoRA adapter on gpt-oss-20b (rank 16, 184.9M trainable; 22.5 hours; stopped after epoch 1 of 2) | Same 40,343 | 68.2% at half an epoch, 70.1% at one | 73.8% |
| OpenJev 4B cross-encoder, zero-shot | 1,000 unanswered CVEs, 2,431 decisions | 50.9% (fixes 344, breaks 788) | 69.2% |

Reasoning effort made no difference, at about 12 times the output tokens per request (5,863 against 474). As a reranker input, the
adapter's output added 0.2 points answered at one epoch and 0.5 at half an epoch; a placebo column in the same place lost 1.1. The
pilot's lead for the language model (69.8% against 53.5%) did not survive the move from 43 decisions to 630, which is the reason every
later test in this section states its sample size and its noise before its result.

### D.5 Rules and NVD's own questions
- **FIRST's clear rules.** FIRST's published v3.1 specification is the citable source for scoring rules. Where its clear rules fire,
  NVD agrees 95-99%, but the encoder already gets those metrics right: at most 240 2025-scored CVEs could change.
- **Forcing FIRST's worst-case default on disputed metrics.** The pick falls from 68.87% to 58.00% exact, and answered from 32.87% to
  28.91%. On the undecided rows alone, 57.5% become 42.9% right. Before 2026, NVD took the higher-scoring value on 37-64% of disputes per
  metric, not the worst case; Scope (36.7%), AV (44.4%) and Integrity (45.6%) go the other way more often than not. The written rule is
  not what NVD did through 2025; section 8.2 shows it moving toward it in 2026.
- **NVD's own questions, asked of a local model.** NVD's CVMAP rationales were rewritten as questions to gpt-oss-20b ("is any privilege
  required?", "is the impact limited or full?"), served at temperature 0 with the masked copy of the reference text (Appendix C) as input. Step 1 asked whether
  the model answers NVD's own question as NVD did on contested rows scored through 2025, against always giving the majority answer; step
  2 applied it as a final pass on the unsure rows of the 2025-scored CVEs, keeping a reader value only when it is among the encoder's top
  two.

| Wording | Step 1, reader vs majority | Step 2, served accuracy before -> after (net CVEs) |
|---|---|---|
| r1, yes/no | PR question only. Of the six C/I/A questions, only IMPACT_A beats its majority (60.97% vs 58.18%); IMPACT_C 49.76% vs 81.01% | PR 91.84% -> 86.96% (-1,131) |
| r2, three-way, answer inferred (3,484 rows over 2,020 CVEs) | PR 68.08% vs 52.12%, C 62.85% vs 51.89%, I 64.40% vs 42.74%, A 69.57% vs 56.94% | Not run |
| r3, r2 plus XSS limited unless more is stated, and "full" made explicit | PR 68.70%, C 68.75%, I 69.82%, A 71.43% (same baselines) | PR 91.84% -> 86.51% (-1,236), C 91.96% -> 89.43% (-586), I 92.41% -> 89.39% (-701), A 94.11% -> 91.62% (-577) |

  The reader beats the majority on NVD's contested rows (step 1) and still lowers the served output (step 2). On the 575 rows in both
  steps it matches NVD on 67-68% in both; off that overlap it matches on 70.29% in step 1 but only 54.88% in step 2. The rows where the
  system is unsure are not the rows where NVD's question has a textual answer; a reader that does well on CVMAP's contested rows is
  answering a different population. At temperature 0 the same prompt gave the same answer on 508 of 574 rows.

### D.6 The fixed screen, fine-tuning, and a strong reader
To stop comparing methods on different samples, a fixed screen was drawn once: 2,000 rows, 500 per hard metric, from the 2025 unsure
rows, with a 2026 counterpart (2,000 rows over 1,822 CVEs, 631 served-wrong rows, every CVMAP CVE excluded). Sizing came from 2,000
redraws of the full gpt-oss r3 run: at 500 per metric, the share of decisive changes that are right had a 95% range of 25.32-31.64%,
and no draw at any size was above 50%, so the screen can tell a method that helps from one that does not.

| Method on the 2025 screen | Share of decisive changes right | Net CVEs |
|---|---|---|
| gpt-oss-20b, r3 questions, no examples | 28.83% of 666 | -282 |
| Qwen3-30B-A3B / Devstral-Small-2 24B / phi-4 / Nemotron 3.5 Lightning | 28.53% / 24.78% / 26.09% / 25.18% | -295 / -348 / -295 / -347 |
| Majority vote of the five models; only where all five agree | 26.80% of 612; 31.27% of 259 | -284; -97 |
| gpt-oss-20b with 2 / 5 / 10 nearest-neighbor examples | 31.02% / 31.40% / 30.60% | -246 / -231 / -251 |
| Prompt variants: description only, question twice, NVD's reason phrases as options, NVD's default rule, temperature 1 | 28.37-30.62% | -243 to -292 |

Every arm is below 50%: on the unsure rows, each of these readers changes more right answers to wrong than the reverse. The five readers
agree pairwise on only 61.24-76.24% of rows, and voting does not rescue them. Retrieved examples do not help because the neighbors
come from the reranker's own similarity search and their majority sides with the served wrong value (271-290 rows) more often than with
NVD's (158-176). Across nine gpt-oss runs on the 500 served-wrong rows, no run reached NVD's value on 162, some did on 254, and all did
on 84; the reachable set is small and unstable.

**Fine-tuning gpt-oss-20b.** A rationale adapter trained on NVD's CVMAP reasons as the reasoning text (3,032 CVEs, 5,147 metric turns,
three epochs) closed 211 / 207 / 206 of the 500 served-wrong screen rows by epoch at 52.00% / 51.50% / 59.51% accuracy, against 206 for
the base model with no examples. CVMAP reasons map nearly one-to-one to the answer, so the reasoning channel taught a tag-to-answer
mapping, and the epoch-1 answers lean to "full" (C:H on 465 of 500 rows, where NVD has 257). If the adapter were applied only where it
is right and the system wrong (an oracle), it would close 211 rows, scaled to PR +3.06, C +2.70, I +2.56 and A +1.50 points; every rule
that can be applied without the answer key loses rows (any disagreement within the top two -407; PR only -101; C/I/A only when the
answer is not "full" -30; "full" over a served non-full value -276), and none of 116 cells (metric, encoder confidence band, where the
answer sits, how many other readers agree) has a net gain. A rejection-sampling adapter (STaR/RFT style: 10,001 hard metric turns over
5,310 CVEs sampled four times each, 68.26% with a sample matching NVD, answers capped at NVD's share, 5,153 turns trained) closed 205 on
2025 and 260 on 2026 against 205 and 243 for the base model in the same format; about 13 rows is rerun noise. Neither adapter offers a
graded confidence to combine with the system's: the top option carries probability 0.99 or more on 1,974 of 1,995 rows, and when the
answer is wrong the mean probability on NVD's value is 0.0004.

**A strong reader on 2026.** Claude Opus 5.5 read the same reference text as the encoder, without vectors, and answered the hard four
only, on 800 2026 CVEs split at NVD's 2026-07-01 scoring date (half before the reader's training cutoff, half after), 200 coin-flip CVEs,
100 served-wrong CVEs without one and 100 others per half, reweighted to the population. It is below the served output on every hard
metric in both halves (after cutoff / before cutoff, reader vs served): PR 83.97 vs 88.45 / 84.10 vs 88.01; C 80.25 vs 86.38 / 82.88 vs
88.01; I 84.61 vs 86.83 / 83.74 vs 86.25; A 83.69 vs 90.02 / 87.16 vs 92.02. On coin flips it ties or trails, except I and A before the
cutoff (+4.00 points each, on 75 and 50 sampled CVEs). After minus before is inside its 95% interval on every metric, so there is no sign
the reader recalls NVD's labels. It is most accurate where it marked the value as stated in the text (85.59-94.00%) and least where it
leaned on the CNA line (31.58-64.71%). The strongest reader tried trails the served output on every hard metric in both halves, and is least
accurate where it leaned on the CNA line rather than on stated text.

### D.7 Signals on the coin flips
Each test and its null were stated before it ran, on the 2025-scored CVEs. The first versions (tie-breaks, a Monte Carlo ceiling, a
neighbor-agreement floor, NVD self-consistency) went to an independent review, which found a pair-orientation bug, double-counted pairs
and an unsafe bound direction; their ceilings were withdrawn and the table holds the corrected reruns.

| Signal | Result |
|---|---|
| NVD behavior tie-break (CNA claim, default lean, severity, assigner and quarter offsets) | best net vs served C +21 CVEs (0.09 points) |
| NVD's own past picks for the same product or assigner | NVD follows the history majority less than half the time in every era |
| Near-identical pairs as a ceiling | pairs disagree at about the coin rate; the served output beats the "ceiling" on PR and I |
| A latent-scenario model over all eight metrics | below the encoder on every metric; the encoder already carries the cross-metric pattern |
| A stated privilege phrase (logic-flaw weaknesses) | present in 44.7% of confident rows vs 11.3% of coin flips: marks where PR is hard, changes no pick |
| Impact keywords, stated actions and scope, "impact identified" classifier, product deployment class, product history, CNA coupling | every rule below the served output on the rows where it applies |
| The CNA's own value on unsure rows, where it differs from the encoder's top value | NVD sides with the encoder on 60.97-68.03% of such rows per hard metric on the 2025-scored CVEs and 58.93-65.24% on 2026, with the CNA on 20.11-35.57% and 21.83-36.16% |
| All of the above as inputs alongside the system's own lean | largest +8 CVEs (A, 0.034 points); weights 0.000-0.136 against 0.27-0.30 for the system's lean |
| The same ten signals as per-metric reranker columns, all training CVEs | no arm clears 70 CVEs over both the served output and a shuffled-column null |
| Removing one piece of text at a time | confident rows change on 2.1-2.7%, coin flips on 50.9-59.4%; NVD sides with the deciding piece about half the time |
| Input length (the case for a cross-encoder) | no coin flip is cut at the window; accuracy flat across length bands; not pursued |

## Appendix E. Determinism and the rebuild proof in full

### E.1 Determinism of the reranker
How it is set (following LightGBM's documentation of these settings): deterministic=true and force_col_wise=true (fixed histogram
construction) on CPU, with random_state 20261002 on every model; everything else that draws at random uses the same seed (the five CVE
folds, each expert's sample of other families' CVEs); lines and picks break ties with stable sorts; library versions are fixed on the
scoring host and recorded with every cached result (Python 3.12.3, LightGBM 4.7.0, scikit-learn 1.9.1, NumPy 2.5.3).

How it was checked:
- Repeat fits (MITRE expert, fold 0, two repeats each): LightGBM's default CPU mode changed 227 of 7,161 CVE picks between repeats (the
  ranking model varied, the binary model did not), 70.7 s per fit; deterministic mode was bit-identical, 64.5 s. The GPU build was faster
  (57.5-58.1 s) but changed 476-495 picks between repeats with or without the deterministic flag, so it is not used.
- Thread count: both models' outputs are bit-identical at 1, 2, 4, 8 and 12 threads on one family's fits and at 4, 6, 8 and 12 on
  another's, and all 28 of fold 0's expert fits give identical picks with 6, 8 or 12 threads per worker. The thread count is still
  recorded with every cached model.
- CPU placement: fit workers are pinned to the cores that share an L3 cache. On a Ryzen 9 5900X (two 6-core dies, SMT) four workers of
  six threads ran fold 0's expert fits in 226.87 s against 259.19 s unpinned, with identical picks in every layout. Machines with no
  measured layout get a rule (about three cores per worker) or none; placement never changes output.
- Model cache: each fitted model is stored under a hash of its exact training input (feature matrix and label bytes, group sizes,
  categorical columns, settings, LightGBM version, model kind), then of the thread count. A model is stored only after a reloaded copy
  reproduces the in-memory predictions bit for bit.
- Stage cache: each step of the pipeline is keyed on its code and the package modules it imports, its command, the content of its input
  files, its settings and the library versions; a cached rerun restores the stored outputs, so a full rerun with every stage cached takes
  seconds.
- Seed: refitting the whole-vector reranker with only LightGBM's seed changed (1 instead of 20261002), out of fold: exact vector +2,330 /
  -2,345 CVEs; answered 47,339 -> 47,614 CVEs, with 4,811 CVEs changing answered status. Of the 4,675 CVEs whose pick changed between right
  and wrong, 4,660 were unanswered under both seeds; 11 of 47,339 answered picks changed.

The measurements match each statement of LightGBM's own documentation of deterministic=true: CPU only, stable "when using the same data
and the same parameters (and different num_threads)", expected to differ with "different seeds, different LightGBM versions, the binaries
compiled by different compilers, or in different systems", and to be paired with force_col_wise or force_row_wise.

### E.2 Packaging and the rebuild proof
Every result in this report can be rebuilt from the repository by three chains: corpus consolidation and the teacher store of Appendix C (data host:
parse, merge, section builder, cleaner and tiers, then the store's layers; three Rust modules do the block split, masking and leak-scan
work); the final section token cache (data host); and the final reranker (GPU host, CPU only: the chain, scoring of new CVEs, the
per-metric reranker and arbitration, confidence, the 95% lines and p_exact, and the inputs for CVEs NVD has not scored).

Each chain is one module per stage inside the repository. Each was rebuilt from an earlier working version and accepted only after
three checks passed:

- **Structure.** A tracer follows each entry point's whole chain without running it (shell scripts, Python imports including path edits
  and environment exports, compiled modules) and applies eleven rules; a chain fails on code outside the repository, version-suffixed
  files, retired modules, reaching test oracles, path edits or loading by file path, exec or eval, reading source code as data, asserts on
  other files' hashes, patching another module's attributes, or any reference it cannot resolve statically. Exceptions need an explicit
  decision; there are none.

| Chain | Repository version |
|---|---|
| Corpus and teacher store, with the cache build | 34 files, 5,546 lines; 0 violations |
| Teacher store alone | 19 files, 3,925 lines; 0 violations |
| Final reranker (chain, scoring, per-metric) | 21 files, 2,879 lines (2,967 with confidence); 0 violations |

- **Output comparison.** A comparison tool checks a reference run against a candidate run, item by item, from a check list per chain
  (tables by column names and types, row count and content hashes; line files by hash with an order-free fallback; JSON leaf by leaf
  with run times dropped; arrays by names, types, shapes and bytes; pickles by bytes or structure). Any reference file that no item covers
  is reported as unchecked, so nothing passes by being left out.

| Comparison | Items identical |
|---|---|
| Corpus chain | 23 of 23 |
| Teacher store | 27 of 27, audit cache included |
| Final section token cache | 7 of 7 |
| Independent leak scan | 2 of 2 |
| Final reranker chain, exact picker label, cold | 23 of 25; the two others are accepted differences (two record fields) |
| Scoring 2026 | 8 of 8 |
| Final reranker chain, graded picker label | 23 of 25; the same two accepted differences |
| Scoring-model refit from an empty model cache | 61 of 61 (all 58 model files byte-identical) |
| Per-metric reranker | 3 of 3 |
| Confidence and lines | every CVE output on 2026 identical; answered counts equal |

  The inputs for CVEs NVD has not scored were checked the same way: the description rule reproduces 141,512 of 141,512 scored training
  descriptions; the CNA vector as of the pull equals the as-of-scoring one on 33,423 of 34,085 scored CVEs; the kernel classifier
  reproduces all 2,650 2026 kernel classes.

- **Timing.** A stage counts as slower when it exceeds the reference by more than max(3 s, 5%), a tolerance set from the spread between
  two same-code teacher runs (largest stage difference 2.12 s on 27.52 s). No production stage was slower: final reranker chain cold
  1,273.40 s -> 1,232.38 s; scoring 2026 52.31 s -> 48.78 s; graded chain with binary models cached 691 s -> 682.92 s; whole data-host
  build 858 s -> 854 s. Scoring-model refit 276.43 s, per-metric reranker 376.58 s (947 s originally), confidence fit 5.27 s. The only
  slower run was the stand-alone leak scan, 132.93 s to 144.46 s on one run each; it is not part of any chain.

Each setting in the package is documented as either a fixed setting (the graded picker label, the model sets, the
confidence composition, the lines by family and era) or an overridable default (cache locations, the recency half-life, which is off).
The data host needs a Python virtual environment, a per-user Rust toolchain and the three Rust modules built with maturin; outputs do not
depend on the build. The structure rules follow the failure modes Sculley et al. (2015) describe for machine-learning pipelines.
