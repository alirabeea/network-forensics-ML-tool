# Experimental protocol

The original CIC-IDS2017 flow-table studies use a 100,000-row seeded course sample and binary orientation BENIGN=0 and MALICIOUS=1. Monday and Tuesday are external to both tabular protocols. Every retained attack category maps to 1. Five randomized candidates per model each use five training folds. We retain fold assignments, scores, parameters, and predictions in the run directory.

## Standard and grouped experiments

The standard split stratifies 80% training and 20% holdout. The grouped study first rounds all 21 numerical inputs to three significant figures, retaining missing-value identity, and assigns all members of each resulting group to a single partition. Among feasible grouped partitions, it chooses the closest test size and class prevalence to the target. Five group-aware training folds then enforce the same isolation. The reports count exact and rounded group overlap and exact groups with conflicting labels. Rounded groups reduce duplicated-feature leakage and can leave related flows, hosts, and capture environments across partitions. A separate analysis on fully excluded captures probes another form of shift.

Each classifier has fold-local median imputation. Logistic Regression also uses log1p and z-score scaling. HistGradientBoosting and Random Forest operate on the original scale. Search scores are malicious-class F1 at 0.5. Threshold selection uses out-of-fold training scores and maximizes F1 under false-positive rate ≤1% and recall ≥95% if feasible. When infeasible, it records the number of feasible thresholds and maximizes unconstrained F1. Model selection prefers a feasible operating point and then the best out-of-fold F1, with false-positive rate and default-threshold CV F1 as tie breakers. The application prefers the grouped model. Test labels are used for reporting after selection. Out-of-fold threshold/model selection scores share the tuning folds and can be optimistic.

Held-out metrics cover accuracy, precision, recall, F1, F2, false-positive and false-negative rates, average precision, ROC-AUC, and confusion counts. Undefined denominators produce null rather than an invented value. FPR is FP/(FP+TN). FNR is FN/(FN+TP). Global feature importance uses repeated permutation on a held-out training validation fold. Importance values quantify model associations and can be shared across correlated features. Scores displayed in the app are uncalibrated model scores.

## Raw-capture experiment

The Monday capture has original second-resolution reference timestamps. Directional endpoints, ports, protocol, and start second establish unambiguous candidate identities. Exact duration and directional packet counts identify structural matches. The verified cohort includes 6,680 pairs (1,850 TCP, 4,830 UDP). All 21 features met the parity gate. Four flow minimum interarrival measurements disagreed. The report records structural pair coverage separately from feature agreement conditional on matched identity.

The Tuesday reference exposes only minute resolution. It uses the same endpoint tuple and minute plus exact duration, packet counts, and directional length totals. Uniqueness is required on both sides. The remaining non-anchor features are checked for parity. Ground truth comes from matching original labels. The Tuesday comparison matched 119 flows (24 TCP and 95 UDP), including 14 FTP-Patator reference labels. The chosen model missed those 14 at both thresholds. Both raw days were excluded in advance from all training, threshold, and model selection. Only successfully paired flows enter PCAP performance metrics. Full-capture triage totals remain unlabeled model predictions.

## Outputs

Use `cs565-forensics evaluate --run results/experiments/course --output results/figures/course` to recompute holdout scores and generate confusion matrices, comparisons, PR and ROC curves, and permutation plots. Candidate/fold results, default and selected thresholds, exact confusion counts, FPR/FNR and time are saved in each study directory and in the figure-directory CSVs. The per-label error table and example files allow review of false positives and false negatives without relying on headline averages. Anonymize endpoints before sharing new capture findings outside the investigation.

Runtime measurements depend on hardware, concurrent load, and input. RSS is the process high-water mark, not a per-model allocation measurement. The run uses a course-sized sample, not the entire available dataset.

## December follow-up

The operating-point audit first reproduced the published default-threshold validation and holdout metrics from the archived prediction files. It then derived thresholds from out-of-fold validation predictions and froze them before reading the corresponding tabular holdout. The F1 profile maximizes F1. The lower-FPR profile maximizes recall subject to FPR at most 1%. The higher-recall profile minimizes FPR subject to recall at least 99.5%. The historical selected thresholds and measurements remain intact in `reports/paper/EXPERIMENT_EVIDENCE.json`.

For grouped boosting, the 0.908762 lower-FPR rule produced 390 validation FPs and 1,583 FNs. FPR was 0.690% and recall was 93.27%. The rule therefore did not reach the original joint target of 95% recall and 1% FPR. On the grouped holdout it yielded 23 FP, 174 FN, 0.163% FPR, 97.04% recall, and 98.30% F1. The 0.214991 higher-recall rule yielded 177 FP, 16 FN, 1.253% FPR, 99.73% recall, and 98.38% F1. The deployed F1-selected threshold yielded 33 FP and 123 FN. Choose the profile according to investigation cost and corroborate decisions with capture context.

The audit reports ten-bin calibration curves, Brier scores, and ECE from real scores. Grouped validation Brier scores were 0.06644 for Logistic Regression, 0.01249 for Random Forest, and 0.01256 for boosting. These scores are useful for ranking and remain uncalibrated on new captures. The 400-draw percentile bootstrap resamples rounded feature groups within each holdout to describe conditional uncertainty. For boosting at its deployed threshold the grouped F1 interval is 98.10%–99.10% and the FPR interval is 0.140%–0.349%. These intervals do not model between-day dependence or domain shift.

The standard and grouped test sets shared 4,793 and 4,672 canonical bidirectional connection keys by held-out row with their respective training partitions. Rounded grouping prevents duplicate feature vectors from crossing the split. Session-related traffic can still cross it. The original sample includes one independent feature group each for Heartbleed and web SQL injection and six for Infiltration. A defensible stratified five-fold multiclass release covering those labels is infeasible in this cohort. CIC-IDS2017 FTP-Patator and SSH-Patator were held out by capture day.

The later byte range of the original Tuesday PCAPNG was disjoint from the earlier excerpt. It remained excluded from all training and threshold selection. Its reference checks paired 155 of 547 extracted flows, including 139 benign and 16 FTP-Patator records. Boosting's default operating point flagged two paired benign flows and missed all 16 attacks. Lower FPR reduced the false positives to one and flagged zero paired attacks. The Logistic Regression higher-recall profile caught 12 of 16 with 106 false positives among 139 benign flows. These outcomes demonstrate the cost of raising sensitivity and the gap between the tabular validation and a held-out family. The later slice represents the same dataset, day, and attack family as the earlier slice. The maximum boosting score among the 16 paired FTP-Patator flows was 0.0173, below even the higher-recall cutoff. Original-reference feature parity passed and the entire attack family was excluded from training, so the threshold failures persisted in the presence of feature alignment.

Two independent Wireshark sample captures exercised real inference without reference labels. Their totals document compatibility and prediction behavior. Benchmark accuracy is computed only for known labeled cohorts. [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures#hypertext-transport-protocol-http)

The result tables are `reports/paper/tables/operating_points.csv`, `reports/paper/OPERATING_POINTS.json`, and `reports/paper/CAPTURE_FOLLOWUP.json`.

## Capture-day follow-up

The follow-up evaluated explicit recording-day splits and frozen models on expert-labeled IoT-23 flows. The candidate results, matching coverage and threshold tradeoffs are documented in [Capture-day generalization and external replay](GENERALIZATION.md).

## Raw-capture ML follow-up

The IoT-23v2 study has a conventional row-stratified 80/20 comparison and a separate capture-held-out evaluation. All three flow classifiers, the singleton classifier, the benign-fit anomaly ranker and the routing ablation were fitted and measured. The mixed-dataset follow-up used separately paired Wednesday training traffic and a fresh benign Thursday replay. Plots, confusion counts, PR curves, per-family and packet-count scores, calibration, timing, and the raw-capture alignment rules are documented with the pinned manifests. [Raw-capture ML results](RAW_CAPTURE_ML.md)

## Default ensemble comparison

The unified scanner's policy was selected with nested capture-group development scores and then evaluated on two untouched IoT-23v2 recordings. The study compares hard and weighted voting, calibrated soft voting, stacking, singleton routing and anomaly input. The weighted vote slightly improved development F1 over the strongest comparable individual classifier. The independent cohort yielded a tie between the ensemble and two individuals, with limited benign support. [Protocol, observed results and tradeoffs](ENSEMBLE.md)

## Final optimization run

The new run compares seventy-four actual grouped, stratified and fusion configurations. Models and thresholds are selected before untouched evaluation. The candidate's apparent gain in high-recall grouped validation did not hold across environments. On the new IoT-23 holdout, both ensembles made the same decisions, with 98.09% FPR. The candidate raised Monday FPR and still missed all 30 FTP-Patator flows. The release stays recommended. [Protocol, comparisons and commands](FINAL_OPTIMIZATION.md) [Frozen evidence and curves](../reports/paper/FINAL_EVALUATION.json)

## Adaptive policy follow-up

The 24-configuration search uses archived grouped scores for hard votes and nested capture-group scores for calibration and stackers. The frozen two-voter candidate failed the behavior-recall promotion gate on 59,673 newly evaluated flows. The 37,766-flow set remains historical diagnostic evidence. The fixed and recalibrated learning curves share the existing CIC held-out partition. [Methods, results and commands](ADAPTIVE_ENSEMBLE.md)
