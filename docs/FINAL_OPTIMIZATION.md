# Final optimization and evaluation

This page archives the original optimization experiment. The Kenjiro and Somfy cohort is now diagnostic. See the follow-up for checksum-verified replays, trivial baselines, and the new capture results. [Capture generalization correction](GENERALIZATION_CORRECTION.md)

## Decision

The new weighted vote earned 96.69% malicious F1, 99.94% recall, and 3.50% false-positive rate (FPR) on grouped development data. It improved grouped F1 by about 0.005 percentage points over the best individual flow classifier, Logistic Regression. On the fresh independent set it made exactly the same classifications as the release ensemble. On the paired CIC Monday benign replay its FPR rose from 0.73% to 3.76%. The optimization candidate is available in **Advanced Settings**. The deployed ensemble remains the recommendation for ordinary scans.

## Data and method

The 26,188 development flows comprise 17,270 benign and 8,918 malicious flows. The earlier IoT-23 development selection was augmented with 702 Wednesday and 2,294 Thursday CIC-IDS2017 benign pairs. Both CIC prefixes shared one group among six capture-family groups. A CIC pair required identity, direction, counts, timing, lengths, and feature parity with the original labeled reference. Thursday's earlier evaluation is historical because this experiment used the prefix for development. Monday, Tuesday, Slammer, and set6 did not enter fitting or threshold selection.

The audit found 15,580 repeated rounded vectors beyond the first, two malicious UDP flows, 8,331 malicious singletons, 583 malicious two-to-four-packet flows, and four malicious flows containing at least five packets. There were no labeled FTP-Patator examples. The publisher left the detailed family field unspecified for 8,809 malicious IoT-23 development flows. Preserve those binary labels and treat the missing family as unspecified.

Five grouped folds separated capture families. Each fold purged rounded modeled vectors from its fitting set when they also occurred in its validation set. Model selection used pooled out-of-fold decisions, with an aspirational 1% FPR, 95% recall, and 95% precision gate when feasible, then ranked by F1, recall, and FPR. Fold-level metrics, mean, standard deviation, and timings are archived independently. The conventional 80/20 run used 20,950 fitting rows, 5,238 held-out rows, and its own five stratified fitting folds. Its held-out partition shared 3,309 rounded feature fingerprints with fitting rows, counted as overlapping held-out rows. Treat its near-perfect metrics as a leakage-sensitive reference.

The 21-feature course, 45-feature raw, and singleton projections were preserved. The existing pipeline median-imputes unavailable rate features, and the Logistic Regression pipeline scales features within each fold. The candidate uses real packet measurements from the same extractor at training and inference. Dataset membership, capture names, identifiers, labels, and signature outputs remain outside predictive features.

The 74 evaluated configurations include 12 Logistic Regression, 14 Random Forest, 12 Histogram Gradient Boosting, eight singleton, eight Isolation Forest, five fusion, and 15 stratified classifier trials. No trials reported fitting failure. Some SAGA fits reached the iteration budget. The grouped Logistic Regression winner used LBFGS. The historical convergences were observed in the execution logs, with fold-level convergence status unavailable in the archived trials.

## Selected configurations

| Grouped winner | Parameters that define the setting | Pooled validation F1 |
| --- | --- | ---: |
| Logistic Regression | C 0.1, LBFGS, L2, no class weighting, 500 iterations | 96.69% |
| Random Forest | 60 trees, depth 18, minimum split 8 and leaf 2, sqrt features, bootstrap, balanced weights | 93.93% |
| Histogram Gradient Boosting | Learning rate 0.15, 140 iterations, depth 6, 12 leaves, minimum leaf 10, L2 5, no class weighting, early stopping disabled | 65.73% |
| Singleton boosting | Learning rate 0.1, 120 iterations, 15 leaves, minimum leaf 12, balanced weights | 99.73% on 18,303 covered rows |
| Isolation Forest | 100 trees, 512 samples, 55% features, automatic contamination | See the labeled anomaly ranking trial and threshold data |
| Weighted vote | Logistic Regression 0.3772, Random Forest 0.3664, boosting 0.2564, cutoff 0.63358 | 96.69% |

Full constructor arguments, per-fold selected results, search spaces, and ranks are in [trial evidence](../reports/paper/FINAL_TRIALS.json) and [selected parameters](../reports/paper/tables/FINAL_SELECTED_PARAMETERS.csv). HistGradientBoosting's singleton incumbent retained its recorded early-stopping option. Expanded flow candidates fixed early stopping off to avoid internal row-level stopping splits.

The fusion comparison included equal and F1-weighted hard votes, two distinct model pairs, and singleton routing. The weighted vote and singleton routing tied on the validation objective, so the first and simpler candidate was retained. It uses each member's own threshold and weights proportional to pooled validation F1. Missing required outputs cause abstention, and the singleton model and Isolation Forest remain supporting evidence. Previous results for calibrated soft voting and stacking remain in the [previous ensemble evidence](../reports/paper/ENSEMBLE_EVIDENCE.json). The new grouped vote yielded the same observed cutoff for Balanced, High Sensitivity and Low False Positives. Only High Sensitivity met its own validation constraint. The grouped trial therefore establishes no distinct low-FPR operating point. The dashboard and scan settings expose this fallback.

## Matched cohort results

| Cohort and model | Accuracy | Precision | Recall | F1 | TP / FP / TN / FN | FPR | FNR |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| New independent, release ensemble | 97.50% | 97.50% | 100% | 98.73% | 116,040 / 2,981 / 58 / 0 | 98.09% | 0% |
| New independent, optimized ensemble | 97.50% | 97.50% | 100% | 98.73% | 116,040 / 2,981 / 58 / 0 | 98.09% | 0% |
| Grouped development, optimized ensemble | 97.67% | 93.64% | 99.94% | 96.69% | 8,913 / 605 / 16,665 / 5 | 3.50% | 0.06% |
| CIC Monday, release ensemble | 99.27% | 0% | Undefined | 0% | 0 / 49 / 6,631 / 0 | 0.73% | Undefined |
| CIC Monday, optimized ensemble | 96.24% | 0% | Undefined | 0% | 0 / 251 / 6,429 / 0 | 3.76% | Undefined |
| CIC Tuesday, optimized ensemble | 88.24% | Undefined | 0% | 0% | 0 / 0 / 105 / 14 | 0% | 100% |
| CIC Tuesday late, optimized ensemble | 87.74% | 0% | 0% | 0% | 0 / 3 / 136 / 16 | 2.16% | 100% |

The new capture-group holdout pairs a Kenjiro malware-capture prefix with a separate Somfy honeypot capture. Its Kenjiro portion contains 116,040 malicious and 2,989 benign labeled flows. Each ensemble flagged 2,981 of those 2,989 benign flows. Each ensemble left all 50 labeled Somfy benign flows unflagged. The 97.50% aggregate accuracy and 98.73% F1 mainly reflect the heavily positive cohort. The optimized ensemble ROC AUC was 0.510. On the prior filtered Okiru and Somfy replay, both ensembles classified 115,354 malicious and 55 benign labeled flows correctly. These results concern specific capture scenarios with related flows. Broad deployment precision and FPR remain unverified.

The raw candidate scan also completed on both new captures. It flagged 119,035 of 119,054 extracted Kenjiro flows and zero of 745 extracted Somfy flows. The labeled evaluation covers the verified matched subset only. [Raw independent replay timings](../reports/paper/FINAL_INDEPENDENT_REPLAYS.json)

## Diagnostic causes and tests

- **Slammer.** All flow votes and both ensembles scored the one supported UDP flow below their cutoffs. Its zero-duration byte and packet rates are unavailable and follow the existing imputation path. The packet specialist score was about 0.0002, and the payload length lay outside that specialist's development range. Malicious UDP coverage remained two development flows. Suricata separately produced two alerts associated with one unique flow.
- **set6.** The original 21-feature classifiers flagged zero. The release's newer component classifiers already flagged 9, 8, and 28 flows individually. Its near-unanimity decision rejected them all. The optimized candidate flagged 9 of 38 flows. Suricata produced 42 alerts associated with 17 different flows, giving 26 combined unique flagged flows. Independent per-flow labels are unavailable, so the added nine flags cannot be counted as true positives.
- **FTP-Patator.** Strict paired CIC comparisons identified 14 and 16 malicious flows in the two Tuesday slices. Both ensembles missed all 30. The prior raw boosting member crossed its own component cutoff on all 30 while the prior forest voted benign on all 30. Optimized boosting flagged 7 of 30 individually and scored 30 benign flows as malicious across the two cohorts. The optimized forest and Logistic Regression supplied no malicious vote for those 30. The singleton specialist correctly abstained. The paired features were finite and the ordered pipeline loaded successfully. Vote suppression and absent FTP training coverage are established. The experiment did not isolate a feature or deployment shift as the sole cause.
- **Controls.** The HTTP, DNS, redirect PCAPNG, and ordinary one-packet UDP captures produced zero final ML or combined flags. Suricata's HTTP and redirect records were checksum diagnostics. The large real Okiru capture completed with 120,000 records, 119,632 inferred flows, and 119,622 flags. See [replays](../reports/paper/FINAL_REPLAYS.json) for outcomes and times.

[Aggregate diagnostic scores](../reports/paper/FINAL_DIAGNOSTICS.json) show score ranges, thresholds, feature missingness, model versions, and abstentions. The reproduction command also writes private per-flow metadata, projected features and preprocessing outputs to a Git-ignored folder. Packet and signature outputs have separate fields throughout.

## Reproduce the experiment

Use the verified local archive and capture filenames from [Dataset](DATASET.md). The release bundles and published results are included in the checkout. Starting the application requires no retraining.

```bash
./scripts/setup.sh
.venv/bin/python scripts/prepare_raw_ml.py --download \
  --manifest configs/optimization-independent.json \
  --source data/raw/optimization --output data/processed/optimization-independent
.venv/bin/python scripts/optimize_detection.py
.venv/bin/python scripts/evaluate_optimization.py
.venv/bin/python scripts/render_optimization.py
.venv/bin/python scripts/render_paper.py
./scripts/start.sh
```

Optimization emits study bundles under `models/optimization` and temporary training rows, scores and intermediate artifacts under `results/experiments/final-optimization`. Holdout scoring runs after policy freeze. The deployed release artifact keeps its original digest. [Metrics and curve evidence](../reports/paper/FINAL_EVALUATION.json) identify the exact bundle and cohort, and [figures](../reports/paper/figures/optimization) are generated from those files. The recorded run used seed 565 and scikit-learn 1.9.1.

The Chromium check exercises the saved evaluation data, chart selectors and exports, followed by repeat capture scans and a narrow layout. With the app running and the Playwright Chromium browser installed, run `.venv/bin/python scripts/verify_performance.py --capture /path/to/slammer.pcap --second /path/to/set6.pcap`. It writes screenshots and downloaded evidence under `.runtime/performance-browser`.
