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
