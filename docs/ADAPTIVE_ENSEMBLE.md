# Adaptive ensemble evaluation

## Deployment decision

The application starts with the existing release policy and Suricata disabled. The optional Adaptive research candidate is available in Advanced Settings. A policy's role in the interface and its evaluation status are separate. The adaptive configuration is a frozen research candidate and failed its predeclared promotion gate.

The release thresholds votes at 0.313464 for raw Logistic Regression, 0.327021 for mixed Random Forest, and 0.052039 for raw Histogram Gradient Boosting. The three positive vote weights are 0.372127, 0.370090, and 0.257783. The largest two sum to 0.742217. The global cutoff is 0.997581, so all three votes are required. These values are vote weights and thresholds.

## Development and policy selection

The model inventory hashes 46 copies and identifies 26 distinct serialized models across installed and research directories. The published inventory records each file alias, architecture, schema, training provenance, decision cutoff, and original validation evidence. The benchmark included the original CIC classifiers, release raw classifiers, mixed forest, optimized raw classifiers, expanded CIC classifiers, capture-balanced classifiers, singleton classifiers, and anomaly rankers. We evaluated candidates built from the three capture-balanced classifiers on a common archived 123,594-row development frame. Its five group folds exclude validation captures from component fitting. Wednesday and Thursday labels previously used in separate experiments remain development evidence here. Training fingerprints and exact group assignments are recorded.

The search assessed 24 configurations, including three single-model controls. It produced 11 unique thresholded prediction vectors. Weight changes that leave both models voting together produce the same decisions. Methods included weighted hard votes, singleton/multi and TCP/UDP routing with existing flow models, sigmoid and isotonic soft votes of capture-balanced RF and HGB, and two logistic stackers. Within each outer fold, three inner group folds generated scores for the calibrators and stackers. The archived component hyperparameters stayed fixed. The reported configuration selection uses development predictions and is conditional on those hyperparameters. Capture/class weighting reflects development objectives and changes the calibration target. Weighted calibration losses do not establish deployment probabilities.

First we screened for pooled recall of at least 95% and FPR at most 1%. Among eligible trials, we ranked capture-balanced accuracy, MCC and F1. RF/HGB hard voting improved capture-balanced validation accuracy to 98.46% but recorded 1.71% pooled FPR. The selected equal LR/RF vote scored 82.18% capture-balanced validation accuracy, 99.12% pooled recall, and 0.78% FPR. Both votes were required at cutoff 1.0. The selection replicated the earlier capture-balanced research decision rule. The three-voter alternatives were also unanimous at their selected points. In nested validation, sigmoid soft voting recorded 17.38% FPR, and isotonic and stacked policies missed more than 43% of the positives at their selected points. Four protocol or length routes did not satisfy both constraints. We kept packet and anomaly evidence separate from the vote. The inventory and trials retain the exact artifacts and parameters.

| Adaptive research component | Weight | Component cutoff | Role |
|---|---:|---:|---|
| Capture-balanced Logistic Regression | 0.5 | 0.529700 | Votes |
| Capture-balanced Random Forest | 0.5 | 0.431630 | Votes |
| Singleton classifier | — | Sidecar cutoff | Evidence when a flow has one packet |
| Isolation Forest ranker | — | Sidecar cutoff | Evidence for investigator review |

## Reserved evaluation

After freezing the policy we measured one new Mirai recording prefix and two separately published normal scenarios. The Mirai labels are from unique matches to the publisher's flow records. Forty-five extracted flows lacked an eligible match and are outside the labeled analysis. The university DNS and controlled web captures use the publisher's scenario annotation. The audit found no identical raw-schema feature vector between this evaluation and the archived capture-balanced development frame. The pooled cohort has 57,686 malicious and 1,987 benign flows. Results use the natural captured prevalence. [IoT-23v2 source](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-52-1/) · [DNS scenario](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-4-only-DNS/) · [Controlled web scenario](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-25/)

| Policy | TP | FP | TN | FN | Balanced accuracy | MCC | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Release | 57,685 | 1 | 1,986 | 1 | 99.97397% | 0.99948 | 0.05033% |
| Adaptive research candidate | 57,681 | 0 | 1,987 | 5 | 99.99567% | 0.99870 | 0% |
| Capture-balanced HGB | 57,683 | 0 | 1,987 | 3 | 99.99740% | 0.99922 | 0% |
| Historical optimized vote | 57,686 | 29 | 1,958 | 0 | 99.27026% | 0.99243 | 1.45949% |

The release's false positive came from the 199-flow web scenario. The release, adaptive candidate and capture-balanced HGB each cleared the 1,787-flow DNS scenario. The candidate missed four additional horizontal port-scan flows. Both the release and the adaptive candidate missed the one labeled C&C-Mirai flow. This gives the release 50.00% macro recall across behavior labels despite 99.99827% pooled recall. The candidate's macro recall is 49.99653%. The predeclared rule required recall preservation versus the release in each behavior with at least ten positives, so the candidate failed the gate. All 1,901 evaluated UDP flows were benign. UDP malicious recall is unavailable.

On the earlier 37,766-flow cohort, the adaptive rule reduced false positives from 33 to 19 and increased false negatives from one to 61. It missed all 41 Gafgyt C&C-HeartBeat flows. HGB detected 40, with 19 false positives and 14 false negatives overall. The release detected all 41. All three missed the one FileDownload label. Complementarity counts and correlations by behavior, transport, capture, and length are in the evaluation JSON. One observed behavior represents almost all positives in each independent evaluation, which limits estimates of performance across other environments.

## Diagnostic replays

- **Slammer**. Both policies flagged zero. All three release voters were below threshold. The singleton score was 0.000218. Expanded CIC RF and HGB each flagged the flow and also flagged the ordinary singleton UDP control on the same destination port. No packet-specific rule or threshold was added.
- **set6**. Release component flag counts were 9, 8, and 28. Their maximum fused vote was 0.629910, below 0.997581. Both policies flagged zero. The older optimized policy flagged nine flows. The capture lacks adjudicated flow-level labels.
- **FTP-Patator**. Across two uniquely matched slices, both policies missed all 30 labeled positives. Expanded CIC RF and HGB each detected all 30. The forest also flagged 39 of 244 paired benign flows. Neither reviewed slice contributed to the new policy selection.
- **Benign controls**. Both policies flagged zero on HTTP, DNS, and ordinary singleton UDP controls. On the 6,680-flow Monday diagnostic, the release flagged 49 and the candidate flagged zero.

The raw development frame included 113,158 malicious TCP flows and five malicious UDP flows. We reviewed CIC-DDoS2019 as a possible source of labeled UDP captures. The publisher download form returned a server error, so this run could not produce an independently verified development/holdout mapping for that corpus. Routing and packet-level anomaly evidence therefore do not establish reliable malicious UDP detection. [CIC-DDoS2019 source](https://www.unb.ca/cic/datasets/ddos-2019.html)

## Reproduction

The existing full-data procedure prepares the archived development inputs used here. Complete that preparation first. [Dataset preparation](DATASET_EXPANSION.md)

```bash
.venv/bin/python scripts/adaptive_ensemble.py prepare --download
.venv/bin/python scripts/adaptive_ensemble.py select
.venv/bin/python scripts/adaptive_ensemble.py evaluate
.venv/bin/python scripts/recalibrate_learning.py
MPLBACKEND=Agg .venv/bin/python scripts/render_adaptive.py
.venv/bin/python scripts/render_paper.py
```

Selection writes a policy, its hash, and trial evidence under `.runtime/adaptive/` before evaluation reads reserved labels or scores. The release distributes corresponding aggregates in `reports/paper/ADAPTIVE_ENSEMBLE.json`, `ADAPTIVE_TRIALS.json`, and `ADAPTIVE_LEARNING.json`. Row-level replay output and captures remain local.

## Learning curves

We refitted the same expanded CIC boosting hyperparameters and selected thresholds within five development-day folds at each measured size. The frozen and size-specific thresholds were scored on identical held-out vectors from the earlier grouped 80/20 partition. At 10,000 rows, balanced accuracy fell from 87.96% to 85.15% after recalibration. At 100,000 rows it rose from 80.91% to 84.26%, and at 500,000 it fell from 79.28% to 77.68%. At 1,581,489 rows it rose from 78.16% to 87.43%. The full-size recalibrated model achieved the highest balanced accuracy among the recalibrated fits. The smallest fit at the frozen point still scored 0.53 percentage points higher. This is an analysis of the existing CIC experiment.
