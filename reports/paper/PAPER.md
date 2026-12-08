# Machine Learning for Network Traffic Forensic Analysis

Ali Rabeea and Mitchell Calapai · University of Massachusetts Amherst

CS 565 Computer Security · Final project · December 2026

## Abstract

Packet captures preserve evidence that can be reviewed after an incident, but packet-by-packet inspection takes time and requires an investigator to decide where to begin. We developed a local application that reconstructs bidirectional TCP and UDP flows and scores them with supervised classifiers. Training used 100,000 eligible rows from original CIC-IDS2017 labeled flow tables. Five-fold randomized hyperparameter search compared Logistic Regression, Random Forest, and Histogram Gradient Boosting. We contrasted a conventional stratified split with a split that kept rounded feature duplicates together. The model selected on grouped training folds achieved 98.66% malicious-class F1 and 0.23% false-positive rate on 20,001 held-out flows. The validation false-positive constraint was infeasible in that grouped study. Same-capture comparison paired 6,680 extracted Monday flows with original reference rows and verified the 21 modeled features on those pairs. On the independently excluded Monday slice, the system flagged 21 of 6,680 matched benign flows. A second excluded raw slice exposes the risks of transferring tabular scores to a previously unseen attack family. The application supplies ranked leads, timestamps, and Wireshark filters for manual review.

## 1. Introduction

A packet capture can answer questions about the endpoints, timing, and direction of a network event. Investigators examining a long capture usually have to narrow the search by protocol, host, or time before inspecting individual packets. Machine learning can supply a second way to prioritize that work. A classifier trained on aggregate transport behavior can summarize thousands of connections before the investigator reviews the raw evidence.

The unit of analysis is a bidirectional flow segment. This distinction matters because an unusual segment does not identify a malicious packet or confirm a compromise. A flow-level score can help an investigator find candidates and preserve the evidence needed for later inspection. It cannot establish attacker intent or substitute for endpoint logs and a full chronology.

## 2. Research questions

**RQ1.** How effectively can supervised machine learning distinguish benign and malicious flows in the CIC-IDS2017 benchmark?

**RQ2.** Which model offers the best validation balance between malicious-class F1, recall, and false-positive rate?

**RQ3.** How reliably does the chosen model operate on raw captures excluded from training and model selection?

**RQ4.** Which parts of forensic triage can the application assist, and which require manual review?

<!-- pagebreak -->
## 3. Background and related work

Sharafaldin, Lashkari, and Ghorbani [1] introduced a controlled traffic generation and labeling process for intrusion detection evaluation. The resulting CIC-IDS2017 release [2] contains network captures alongside flow summaries. This makes it possible to study tabular classifiers and then examine whether their feature contract can be reproduced from packets. The lab environment collected background and scheduled attack traffic across five workdays in July 2017.

Engelen, Rimmer, and Joosen [3] identified material errors in the dataset, including legacy TCP termination behavior, flag counts, and labels. Their analysis motivated three choices here. First, we retain the original labels and source rows to make errors traceable. Second, we measure feature agreement by pairing extracted and published flows. Third, we avoid known incompatible feature columns. Our results refer to the original dataset and its label conventions. They do not validate the correctness of every original label.

## 4. Dataset and cohort

We acquired the original TrafficLabelling archive from a pinned public mirror of the publisher's release [2, 8]. The verified archive SHA-256 is `7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a`. Six Wednesday through Friday tables supplied eligible training and tabular test flows. We excluded Monday and Tuesday by filename before sampling. A seed-565 uniform sample of 100,000 eligible TCP and UDP rows limited memory and repeated model fit time. The full capture days and eligible source distributions remain documented in the run provenance.

| Prepared label | Count | Prepared label | Count |
|---|---:|---|---:|
| Benign | 70,616 | DoS GoldenEye | 558 |
| DoS Hulk | 12,526 | Bot | 104 |
| PortScan | 8,587 | Web Attack - Brute Force | 84 |
| DDoS | 6,892 | Web Attack - XSS | 33 |
| DoS slowloris | 299 | Infiltration | 6 |
| DoS Slowhttptest | 293 | Heartbleed / Web SQL | 1 each |

The six supplied tables parsed to 2,143,518 records before eligibility checks. Of these, 288,602 lacked a label and 1,063 labeled rows used protocols outside TCP and UDP. Numeric quality checks found 1,093 missing or nonnumeric cells, 3,239 infinite cells, and 2,282 finite negative cells in modeled columns of TCP and UDP candidates. The loader records these counts before sampling. Every recognized attack label maps to 1, while benign maps to 0. Original attack strings and source indices remain available for audit.

The cohort has large classes for some attack families and single-digit counts for others. Its aggregate scores largely reflect the dominant classes. FTP- and SSH-Patator are absent from training because their capture day was reserved for raw evaluation, so they can only inform an out-of-training-family study.

<!-- pagebreak -->
## 5. Packet capture reconstruction

The Streamlit interface and CLI share the same analysis service. The service checks file integrity and limits, decodes link and transport headers with a bounded parser, groups packets into flows, projects the modeled feature vector, and runs a saved preprocessing and classification pipeline. The result includes a capture fingerprint, counts of skipped records, one row per supported flow, and an investigation report.

Classic PCAP and PCAPNG are recognized by their binary headers. PCAPNG parsing observes section byte order and interface timestamp resolution. IPv4 and uncomplicated IPv6 TCP and UDP are supported. Fragmented packets and IPv6 extension chains are skipped with counts. A capture with broken record framing fails explicitly. For supported records, packet lengths and timing are accumulated incrementally without retaining application payloads. A flow key uses protocol and an unordered endpoint pair. Direction comes from the first observed record, with direction inherited at the legacy duration timeout.

We used the upstream CICFlowMeter repository [4] and the documented v3 behavior [3] to choose framing and feature semantics. The examined upstream command accepts a PCAP file or folder and an output folder, uses jNetPcap, and outputs flow CSV files. Its current TCP handling differs from the version that produced the published labels. Our local adapter deliberately closes a TCP flow on the first FIN after its opening packet and expires a segment after 120 seconds. It includes observed Ethernet minimum-frame padding in the CIC lengths where the original reference does so, while preserving the true payload byte count separately. Timing is measured in microseconds. An undefined byte or packet rate at zero duration becomes missing.

## 6. Compatibility checks

The 21-feature intersection includes directional counts, length sums and statistics, rates, and directional or aggregate interarrival statistics. We exclude the duplicate header-length column, known incompatible flag counts, aggregate length columns with legacy counting differences, and other fields without parity evidence. Packets, times, and endpoint metadata remain accessible for manual inspection.

For the genuine Monday excerpt, we compared directional endpoints, ports, protocol, and starting second to form 6,822 unambiguous candidate pairs. Exact duration and both directional packet counts retained 6,680 pairs, including 1,850 TCP and 4,830 UDP flows. Thus 97.9% of candidate identities passed the structural check. Twenty feature columns had 100% agreement conditional on that cohort, and flow minimum interarrival time differed in four pairs (99.94% agreement). We set relative tolerance to 1e-7 for most calculations and 0.5% for selected rounded IAT fields. The result supports use of the selected features with these capture conventions. Unmatched or ambiguous flows remain outside the paired accuracy analysis.

For a raw reference with only minute resolution, the match also requires exact duration, counts, and directional byte totals, with uniqueness on each side. Other modeled features remain independent parity checks. Timestamps alone are insufficient to transfer a label.

<!-- pagebreak -->
## 7. Preprocessing and model training

Only the ordered predictive allowlist enters a classifier. Endpoints, ports, timestamps, capture filenames, row IDs, and labels are kept outside the numerical matrix. Numeric coercion converts malformed values and infinities to missing. Negative feature values also become missing. A median imputer estimates values within training data. Logistic Regression applies `log1p` to nonnegative features and standardizes the transformed features. Random Forest and Histogram Gradient Boosting use the imputed original scale. We used scikit-learn pipelines [5] to fit any learned transformation separately inside each fold and save it alongside the classifier.

We considered Logistic Regression as a baseline for tractable comparison. Its search varies C and class weighting. Random Forest varies ensemble size, depth, split and leaf constraints, feature subsampling, and class weights. Histogram Gradient Boosting varies iterations, learning rate, leaf size and count, L2 regularization, and class weights. Each model receives five randomized settings and five training folds. The budget keeps the course run on a student workstation while exploring separate complexity and class-weight choices. Wider searches can use the same CLI and seed.

## 8. Statistical evaluation

The standard study uses an 80,000/20,000 stratified split. The grouped study rounds every model feature to three significant figures and keeps identical rounded vectors together in both holdout and training folds. It selected 79,999 training and 20,001 test rows while preserving approximately the same class prevalence. This separates duplicates and a defined near-duplicate proxy. It can still retain related traffic from the same underlying host, connection, or day across partitions.

Hyperparameters maximize malicious-class F1 at threshold 0.5 across training validation folds. After choosing hyperparameters, we use out-of-fold predictions from the training partition to select a threshold. The comparison prefers a threshold with recall at least 95% and FPR no more than 1%. If this combination is infeasible, it records the failure and selects the highest validation F1 threshold. Among models it prefers a feasible threshold, then validation F1, lower validation FPR, and default-threshold CV F1. The grouped protocol is designated for deployment because it enforces feature identity isolation. No final test labels are used to select the configuration or threshold.

Malicious traffic is the positive class. Precision conditions on flags, recall on attack labels, and false-positive rate on benign labels. F1 is the harmonic mean of precision and recall, while F2 weights recall more heavily. The false-negative rate is the fraction of attacks missed. Average precision summarizes the precision-recall curve, and ROC-AUC summarizes the true-positive and false-positive tradeoff. Metrics with absent denominators are undefined. We compute both default and validation-selected operating points.

<!-- pagebreak -->
## 9. Held-out results

| Protocol | Model | Threshold | Accuracy | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| Standard | Logistic | 0.6173 | 93.69% | 84.86% | 95.56% | 89.89% | 7.095% |
| Standard | Random Forest | 0.7375 | 98.74% | 97.71% | 97.99% | 97.85% | 0.956% |
| Standard | Histogram GB | 0.8716 | 98.73% | 97.74% | 97.94% | 97.84% | 0.942% |
| Grouped | Logistic | 0.6260 | 94.42% | 88.12% | 93.62% | 90.78% | 5.253% |
| Grouped | Random Forest | 0.5684 | 99.24% | 99.21% | 98.20% | 98.70% | 0.326% |
| Grouped | Histogram GB | 0.7542 | 99.22% | 99.43% | 97.91% | 98.66% | 0.234% |

![Figure 1. Malicious-class precision and recall on the grouped holdout. Legend values are average precision.](figures/grouped_pr.png)

The standard validation selected Random Forest with 97.39% out-of-fold F1. The grouped validation selected Histogram Gradient Boosting with 97.53% out-of-fold F1, versus 97.47% for Random Forest. No grouped candidate threshold met both desired validation constraints. At its selected threshold the chosen model had 98.33% OOF recall and 1.38% OOF FPR. On the grouped holdout the fitted model had F2 0.9821, average precision 0.9992, ROC-AUC 0.9997, and 2.09% FNR. The reported held-out difference between the tree ensembles is small. It does not change the training-based choice.

The grouped boosting fit, search, and OOF threshold scoring took 92.1 seconds. The equivalent grouped forest stage took 260.4 seconds. Grouped boosting scored 20,001 tabular flows in 0.052 seconds in that run. These times are single-environment observations and omit feature extraction. The process high-water RSS was approximately 842 MiB. Optimum settings, default thresholds, runtime CSVs, and other curves remain in the experiment artifacts.

<!-- pagebreak -->
## 10. Duplicate leakage and operating tradeoffs

The prepared cohort contained 75,336 distinct exact feature vectors and 73,602 distinct rounded vectors. Excess exact duplicates were 24.66% of all rows. There were 199 exact feature groups with conflicting binary labels. The standard holdout shared exact vectors with training for 5,207 of 20,000 rows and rounded groups for 5,651. The grouped holdout shared zero in either category. Grouping changed the examples in the holdout, and tree scores were slightly higher in this grouped test. That comparison demonstrates sensitivity to the partition and supplies no basis for assuming that duplicates alone caused optimistic scores. Both tabular holdouts still draw from the same measured lab sessions.

The selected threshold on grouped boosting reduced holdout false positives from 79 to 33 and increased missed attacks from 59 to 123. Holdout F1 at 0.5 was 98.83%. Threshold selection took place without those labels. The held-out default threshold is useful context for explaining the operational cost of the higher, preselected threshold.

![Figure 2. Validation permutation importance for the deployed model. Whiskers show dispersion over three repeats.](figures/grouped_importance.png)

## 11. Error cases

The highest-scoring benign holdout example (Wednesday source row 376,052) scored 0.9998. It included 5 forward and 6 backward packets over 77,881 microseconds, and 10,427 CIC length bytes in the backward direction compared with 367 forward. The pronounced size asymmetry is worth checking against the underlying service and peer history. These observations do not isolate the cause of the score. In an investigation, a strong benign outlier can waste review time if ranked without service and host context.

The model missed 123 attack-labeled holdout flows. Examples include 84 DoS Hulk, 11 Bot, 9 DoS GoldenEye, and 6 web brute force. A Friday morning Bot-labeled row (113,098) scored 0.0138. It consisted of one forward and one backward packet over 99 microseconds and recorded six CIC length bytes per direction. A very short segment can contain little behavioral information and can resemble commonplace traffic after legacy padding. The predictor also lacks session history and host context. Analysts should correlate related connections and independent telemetry even when individual scores are low.

<!-- pagebreak -->
## 12. End-to-end raw capture evaluation

We passed the same selected model and threshold directly into the production capture pipeline. The original Monday and Tuesday files were excluded before any tabular fitting, tuning, or model selection. Downloaded byte ranges preserve original packet bytes. Incomplete final records are removed. A selected non-prefix slice also carries the original PCAPNG section and interface headers. The cutoff can truncate the lifetime of flows near interval boundaries.

| Raw capture | Packets | Extracted TCP/UDP flows | Paired labels | Paired outcomes |
|---|---:|---:|---:|---|
| Monday | 109,931 | 7,914 | 6,680 benign | 6,659 TN and 21 FP |
| Tuesday | 93,971 | 454 | 105 benign and 14 FTP-Patator | 105 TN and 14 FN |

Monday paired coverage was 84.41%. Its paired false-positive rate was 0.314%, compared with 0.449% at threshold 0.5. No malicious labels were available in that slice, so it cannot estimate attack recall or ROC-AUC. Extraction took 0.81 seconds in one CLI run. The same run skipped 2,740 unsupported records with no malformed or snaplen-truncated records. On all 7,914 Monday flow predictions, the application flagged 71. Those unlabeled-upload results represent the triage workload, while the 21 false positives come only from paired reference labels.

Tuesday paired 119 flows (26.21% of the extracted flows), including 105 original benign labels and 14 FTP-Patator labels. All independently checked features met the parity gate. One rate measurement differed in the paired cohort. The deployed model missed all 14 paired attack flows at both the selected threshold and 0.5. It flagged none of the paired benign flows. Average precision was 0.627 and ROC-AUC 0.959, so the ranking retained signal even though those fixed thresholds found no paired attacks. The application flagged 27 of all 454 extracted flows, all outside the paired cohort. Extraction took 0.69 seconds in the demonstration run and skipped 42 unsupported records. The lower pairing coverage and small attack count mean this result describes the slice, not the full Tuesday capture.

## 13. Investigative use

The dashboard shows capture metadata, extraction coverage, and the selected model. A reviewer sorts by model score, filters by protocol and endpoints, and examines the relevant size and timing fields. Each row includes UTC capture bounds, endpoint ports, and first and last observed record ordinals. The application creates a Wireshark display filter with both endpoint directions and capture-time bounds at microsecond precision [6]. Other records may fall inside the ordinal range. A filter narrows the evidence review and does not establish that every matching packet belongs to an attack.

The file hashes, model identifier, settings, and time range can accompany the exported CSV/JSON and HTML findings. The investigator can verify the original capture and compare it with endpoint logs, host context, and surrounding flows. Scores are uncalibrated rankings. Global permutation importance describes associations on validation data and offers no individual causal explanation. This use follows established forensic practice of preserving and examining original evidence [7].

<!-- pagebreak -->
## 14. Threats to validity and limitations

**Dataset age and coverage.** CIC-IDS2017 is a controlled 2017 study. It reflects a specific capture setup, application mix, and attack schedule. Modern encrypted traffic exposes fewer visible details to an investigator and different statistical behavior to a classifier. Its training classes cannot represent unknown attack families or every benign workload.

**Ground truth.** Original labels are evidence supplied by the dataset, with documented errors in timing, flow termination, and direction-sensitive assignment [3]. We preserve them for reproducibility. Exact agreement on anchored feature fields confirms the matching gate rather than an independent percentage. Agreement on remaining fields provides the stronger parity check. A capture excerpt can omit part of a connection, and label pairing favors flows complete enough to match. Accuracy on paired rows does not describe all extracted flows.

**Dependence and class imbalance.** Rounded grouping prevents observed feature overlap. It does not isolate every relationship among hosts, ports, applications, and time periods. Capture-day holdout is a stronger shift, but two bounded slices provide limited evidence. The two-class slice samples one attack family, and rare tabular classes yield unstable rates. We report aggregate and per-family errors together to prevent common classes from masking the tail.

**Transport visibility and score meaning.** Unseen link types, malformed or truncated records, unsupported protocols, NAT, encryption, and missing packets can change coverage or interpretations. We preserve packet ordinal spans and endpoints, while the detector uses flow behavior extracted from the available packet records. Model scores should be treated as prioritization signals. High scores do not confirm malicious behavior, and low scores do not rule it out.

## 15. Conclusions and future work

**RQ1 and RQ2.** Both tree ensembles scored strongly on the original tabular cohorts. Grouped validation selected Histogram Gradient Boosting, which reached 98.66% F1 on the corresponding held-out set. The validation constraint remained infeasible at the tested settings. The selected threshold reduced benign alerts on the held-out table, with a measurable recall cost.

**RQ3.** Byte-level parsing and paired feature comparisons supported the deployed 21-feature schema in the bounded original captures. Monday demonstrated low false-positive behavior on paired benign flows. Tuesday tests a previously unseen attack family, where the held-out tabular score is a poor substitute for raw-capture evaluation.

**RQ4.** The app shortens the path from a packet capture to a reviewable list of flows. Stronger evidence requires correlation with the original packet stream and independent logs. Future tests should evaluate multiple environments, use capture-group and family holdouts, and assess calibration and threshold stability before operational deployment.

<!-- pagebreak -->
## 16. Follow-up on operating points and uncertainty

The earlier study and its held-out results remain unchanged. This follow-up uses its archived out-of-fold predictions to derive three policies. The first maximizes malicious-class F1. The second maximizes recall with false-positive rate capped at 1%. The third minimizes false positives subject to 99.5% recall. No holdout scores enter threshold selection. The lower-FPR rule confirms that the cross-validated 1% FPR and 95% recall targets were jointly infeasible for the chosen grouped boosting model.

| Grouped boosting policy | Threshold | Validation recall / FPR | Holdout recall / FPR | Holdout FP / FN |
|---|---:|---|---|---|
| Fixed 0.5 | 0.500000 | 99.06% / 1.800% | 99.00% / 0.559% | 79 / 59 |
| Validated default / max F1 | 0.754194 | 98.33% / 1.377% | 97.91% / 0.234% | 33 / 123 |
| Lower false positives | 0.908762 | 93.27% / 0.690% | 97.04% / 0.163% | 23 / 174 |
| Higher recall | 0.214991 | 99.50% / 2.423% | 99.73% / 1.253% | 177 / 16 |

At the grouped validation-selected threshold, 400 bootstrap draws over rounded feature groups gave a descriptive 95% interval of 98.10% to 99.10% for boosting F1 and 0.140% to 0.349% for FPR. The process captures uncertainty within the sampled holdout. Dependence among different feature vectors or across capture days remains outside that interval. Despite zero rounded feature overlap in the grouped split, 4,672 grouped test rows shared a bidirectional connection key with training. The standard split had 4,793 such rows.

The grouped validation Brier scores for Logistic Regression, Random Forest, and boosting were 0.06644, 0.01249, and 0.01256. Reliability diagrams are available in Model Performance. Those scores describe calibration on the labeled benchmark cohort. Deployment scores remain uncalibrated for a new capture.

Production inference remains binary. The training sample has one independent rounded group each for Heartbleed and web SQL injection and six for Infiltration. An attack-category model covering those classes would need more independently labeled support. FTP-Patator was excluded entirely when Tuesday was reserved for raw evaluation.

<!-- pagebreak -->
## 17. Additional capture verification

We selected a later disjoint byte range of the original Tuesday capture and froze the validation-only thresholds before replaying it. The later excerpt contained 94,756 packet records and 547 supported flows. It paired 155 flows (139 benign and 16 FTP-Patator) with the original reference CSV. The paired feature comparison passed the existing parity gate. The range comes from the same held-out day and attack family as the prior Tuesday excerpt.

| Grouped model, validated default | True negatives | False positives | False negatives |
|---|---:|---:|---:|
| Logistic Regression | 126 | 13 | 16 |
| Random Forest | 137 | 2 | 16 |
| Histogram Gradient Boosting | 137 | 2 | 16 |

All three models at their deployed thresholds detected zero paired attacks. Boosting assigned the paired FTP-Patator flows a maximum score of 0.0173, below even its 0.215 higher-recall cutoff. The paired feature comparison passed and the training cohort excluded FTP-Patator. The observed scores support a transfer limitation for this family despite feature alignment. Boosting's stricter lower-FPR profile produced one false positive and still missed all 16. Logistic Regression's higher-recall profile detected 12 paired attacks and flagged 106 of 139 benign flows. Capture boundaries and the 28.34% match rate limit inference beyond the matched cohort. The original 14 FTP-Patator misses remain a separate historical result.

Two independent Wireshark sample captures exercised real inference on different traffic and container formats. A classic PCAP with an HTTP request and response produced two flows from 28 packets. A separate PCAPNG with HTTP redirects produced 48 flows from 271 packets. These compatibility tests have no independent per-flow attack labels. We report flow counts and model agreement without an accuracy estimate. [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures#hypertext-transport-protocol-http)

The redesigned local application can score the same flow table with all three released models. The analyst can filter by a specific model's flag, any flag, unanimous flags, or disagreement. Each export preserves the actual model decisions and capture provenance. The UI keeps benchmark accuracy, model predictions on uploaded captures, and the analyst's interpretation separate.

<!-- pagebreak -->
## References

[1] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani. “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.” ICISSP, 2018, pp. 108–116. [DOI](https://doi.org/10.5220/0006639801080116)

[2] Canadian Institute for Cybersecurity, University of New Brunswick. “Intrusion Detection Evaluation Dataset (CIC-IDS2017).” [Publisher](https://www.unb.ca/cic/datasets/ids-2017.html)

[3] G. Engelen, V. Rimmer, and W. Joosen. “Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study.” IEEE Security and Privacy Workshops, 2021, pp. 7–12. [DOI](https://doi.org/10.1109/SPW53761.2021.00009) [Extended documentation](https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html)

[4] A. H. Lashkari et al. CICFlowMeter, upstream source inspected at commit `98a5ebad0df579cc8b43eedd3421b3ae87699901`. [Repository](https://github.com/ahlashkari/CICFlowMeter/tree/98a5ebad0df579cc8b43eedd3421b3ae87699901)

[5] F. Pedregosa et al. “Scikit-learn: Machine Learning in Python.” Journal of Machine Learning Research, 12, 2011, pp. 2825–2830. [JMLR](https://jmlr.org/papers/v12/pedregosa11a.html)

[6] Wireshark Foundation. Wireshark User’s Guide, “Building Display Filter Expressions.” [User guide](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)

[7] K. Kent, S. Chevalier, T. Grance, and H. Dang. Guide to Integrating Forensic Techniques into Incident Response. NIST SP 800-86, 2006. [DOI](https://doi.org/10.6028/NIST.SP.800-86)

[8] bencorn. CICIDS2017 mirror of the original Canadian Institute for Cybersecurity artifacts. Revision `811c007f08d693a8a8b4226c197c138391806ce6`. [Pinned archive and captures](https://huggingface.co/datasets/bencorn/CICIDS2017/tree/811c007f08d693a8a8b4226c197c138391806ce6)

## Reproducibility

The repository README supplies the commands for acquisition, preparation, reference comparison, experiments, and inference. The study uses random seed 565. Original acquisition hashes and study selection are recorded in the output JSON. Model sidecars record the software environment and feature checksum. Rebuilding the figures from the saved scores checks the numerical agreement with the exported metrics. The artifact directory contains separate raw evaluation results, including the full counts, comparison coverage, exclusion rules, and timings.

Engineering tests use small synthetic packet fixtures for deterministic framing, timing, export, and error-handling checks. Separate integration tests replay the genuine bytes above with the real fitted model. Synthetic outputs do not contribute to any result presented in this paper.

## Capture-day follow-up

The subsequent recording-day and external IoT-23 experiments found a large validation gap, low raw-flow label coverage and a recall versus false-positive tradeoff. The original benchmark remains the historical result. See the [follow-up methodology and measurements](https://github.com/alirabeea/network-forensics-ML-tool/blob/fix/ml-generalization/docs/GENERALIZATION.md).

<!-- pagebreak -->
## Offline signature replay

On December 6, 2026, the automated setup validated 53,670 Emerging Threats Open and Suricata event rules on Suricata 8.0.8. The standalone engine and application agreed on packet references, endpoints, timestamps and rule identity. Two SQL Slammer rules matched the same packet and produced one combined flow finding. In the Bootcamp set6 sample, 42 alerts matched 17 of 38 flows, including LokiBot and HTTP anomaly evidence. The three released ML classifiers flagged zero flows in both captures.

| Capture | Extracted flows | Total Suricata alerts | Combined findings (boosting) |
|---|---:|---:|---:|
| Slammer | 1 | 2 | 1 |
| Bootcamp set6 | 38 | 42 | 17 |
| Wireshark HTTP | 2 | 28 | 0 |
| Wireshark HTTP redirects | 48 | 270 | 0 |
| tcpdump DNS | 1 | 0 | 0 |
| Synthetic UDP control | 1 | 0 | 0 |

Every alert in the two HTTP controls was a TCP checksum diagnostic. The application retains these records for capture-quality review and excludes them from combined findings. Random Forest separately flagged one of the two flows in the first HTTP control. The DNS capture and a synthetic harmless UDP control on port 1434 produced zero signature alerts. These replays demonstrate evidence handling across captures. They provide no independent per-flow ground truth for set6 and do not estimate a false-positive rate. [Rules provenance and replay commands](https://github.com/alirabeea/network-forensics-ML-tool/blob/fix/ml-generalization/docs/SURICATA_VERIFICATION.md)

<!-- pagebreak -->
## Raw-capture machine learning follow-up

We reconstructed raw flows in IoT-23v2 and joined publisher labels using a unique directional identity, packet counts and duration. The 45-input schema adds transport and bounded payload summaries, flag and header statistics, and prior flow activity. The fitted models use no addresses, ports, filenames or signature outputs as predictors. Five capture-group folds selected an IoT-23 Random Forest. The model reached 99.64% validation F1 and 0.43% validation false-positive rate. Development support was imbalanced across protocols, with just two malicious UDP and 63 benign TCP flows among 23,192 fitting examples.

| Independent IoT-23 replay | Recall | False-positive rate | TN / FP / FN / TP |
|---|---:|---:|---|
| Original grouped boosting | 0.00086% | 0.29% | 3044 / 9 / 116557 / 1 |
| New 45-input forest | 100% | 2.13% | 2988 / 65 / 0 / 116558 |
| IoT-23-trained 21-input boosting | 99.999% | 2.03% | 2991 / 62 / 1 / 116557 |

Every positive in this independent cohort comes from one Hajime horizontal scan. A nine-feature singleton-packet model detected this behavior, but all positive packet patterns recur in development at that feature resolution. The schema-disjoint packet evaluation contained only benign traffic. Routing the packet and flow classifiers did not improve the aggregate confusion counts. A benign-fit Isolation Forest produced a 13.49% false-positive rate at its review cutoff. Anomaly ranks remain separate from malicious classifications.

Adding 702 matched benign Wednesday CIC-IDS2017 flows reduced false positives from 626 of 2,287 (27.37%) to two of 2,287 (0.087%) on a new Thursday benign excerpt. The original grouped CIC model produced zero flags there and had seen some Thursday tabular data during development. The Thursday subset supplies no independent estimate of attack recall. The earlier unaugmented forest flagged 15 of 38 set6 flows and three of the 14 original FTP-Patator attacks, with eight false positives among 105 benign flows in the latter slice. Slammer remained an ML miss. These observations support improved scan detection and benign adaptation without establishing transfer to unrelated malware. [Methods, artifacts and limitations](https://github.com/alirabeea/network-forensics-ML-tool/blob/fix/ml-generalization/docs/RAW_CAPTURE_ML.md)

<!-- pagebreak -->
## Unified scanner and ensemble evaluation

We compared hard voting, validation-weighted voting, calibrated probability averaging, and stacked classifiers using five outer capture-group folds. Inner group-held-out predictions supplied voting weights, calibration and stacking. Repeated rounded feature vectors were removed from each fitting split as applicable. Frozen base-model hyperparameters came from earlier development work. The selected weighted vote uses an IoT-23 Logistic Regression, an IoT-23 plus CIC Random Forest, and an IoT-23 boosting classifier. Its cutoff requires agreement from all three classifiers. Missing required scores produce an abstention. Singleton and anomaly results remain supporting evidence, and Suricata runs separately.

| Capture-group development | Recall | F1 | False-positive rate |
|---|---:|---:|---:|
| Weighted vote | 99.97% | 99.03% | 1.15% |
| Equal hard vote | 99.93% | 99.01% | 1.15% |
| Logistic Regression | 99.98% | 99.02% | 1.17% |
| Stacking | 90.97% | 94.45% | 0.995% |

We froze the policy before scoring labeled Okiru and Somfy captures. After removing 4,198 full-schema rounded recurrences with development, the evaluation retained 115,354 positives from a single Okiru recording and 55 benign flows. The ensemble and two individual classifiers classified all retained rows correctly. The isolated recording and small benign denominator limit transfer and false-positive claims. On the previously inspected Hajime cohort the ensemble achieved 100% recall with 2.06% false positives. It missed all 30 paired FTP-Patator attacks and generated no ML flags on Slammer or set6. The combined scanner attributed one Slammer flow and 17 set6 flows to signature evidence. [Methods and reproducible evidence](https://github.com/alirabeea/network-forensics-ML-tool/blob/fix/ml-generalization/docs/ENSEMBLE.md)

<!-- pagebreak -->

## Final optimization and independent evaluation

We froze a new weighted voting candidate after 74 configurations across grouped and stratified folds, supervised and anomaly models, and fusion strategies. The grouped development cohort comprised 26,188 IoT-23 and strictly matched CIC flows. It contained 8,918 malicious flows, only two malicious UDP examples, and no FTP-Patator examples. We removed rounded feature matches from each grouped fitting fold when validation contained an equivalent vector. The separate conventional 80/20 partition retained 3,309 overlapping held-out rows. Its measurements quantify the sensitivity of row-level evaluation to repetitions.

The strongest grouped individual flow model was Logistic Regression at 96.686% F1. The weighted vote reached 96.691% F1, 99.944% recall, and 3.503% false-positive rate. The candidate combined three thresholded flow classifiers using weights derived from their observed validation F1. The packet classifier and anomaly ranker provided separate evidence. All three validation profile definitions selected the same attainable candidate decision threshold. The 1% false-positive and 95% recall objectives were infeasible together for this search.

| Evaluation | True positive | False positive | True negative | False negative |
| --- | ---: | ---: | ---: | ---: |
| Independent IoT-23, both ensembles | 116,040 | 2,981 | 58 | 0 |
| CIC Monday, release | 0 | 49 | 6,631 | 0 |
| CIC Monday, optimized | 0 | 251 | 6,429 | 0 |
| CIC Tuesday FTP pair cohorts, optimized | 0 | 3 | 241 | 30 |

The independent IoT-23v2 holdout combined a Kenjiro capture prefix and a Somfy honeypot recording. Both ensembles achieved 98.73% F1 while incorrectly flagging 98.09% of benign flows. Class imbalance explains why F1 and the confusion counts tell different stories. Kenjiro contained 2,989 labeled benign flows, and 2,981 were flagged. None of 50 benign Somfy flows was flagged. This contrast demonstrates capture-dependent behavior. It does not establish an operating point suitable for arbitrary traffic. Findings on older independent captures remain in the original results.

![Figure 12. Exact independent confusion counts. The shading represents each actual class row.](figures/optimization/independent-confusion.png)

<!-- pagebreak -->

## Diagnostics and research dashboard

Slammer's singleton UDP flow had missing time-normalized rates and a payload length outside the specialist's development range. Both ensembles returned a zero vote. Suricata independently found the flow. On set6 the candidate raised nine ML-only flags, while signature rules flagged 17 other flows. Per-flow labels are unavailable, and the nine flags cannot be counted as verified true positives. In the two FTP-Patator cohorts, optimized boosting voted positive on seven attacks but also on thirty benign flows. Its other optimized ensemble members did not vote positive on the thirty paired attacks. Feature parity and finite projected values on the FTP pairs support these observations. They do not establish that any isolated feature caused the errors.

The new Model Performance view exposes grouped and independent results, threshold curves, false-negative counts by labeled cohort, and measured search trials. Trial heatmaps preserve missing combinations. The user can inspect the candidate without changing the scanner's automatic default. The release ensemble remained the deployment choice because the candidate increased false alerts in the CIC Monday replay and provided no benefit on the fresh holdout. Establishing broad generalization will require independent labeled TCP and UDP attacks and benign traffic from additional network environments.

![Figure 13. Random Forest grouped search showing only measured parameters, validation tradeoffs, and variation by fold.](figures/optimization/random-forest-search.png)

## Class imbalance and capture generalization correction

The release ensemble flagged 116,040 malicious and 2,981 benign flows in the previously inspected Kenjiro and Somfy cohort. It left 58 benign flows unflagged and missed no labeled malicious flows. Always predicting malicious would have scored 97.45% accuracy and 98.71% malicious F1. The release reached 97.50% accuracy and 98.73% F1, with 50.95% balanced accuracy, 1.91% specificity, and an MCC of 0.1364. Its average precision of 97.50% was close to the 97.45% class-prevalence line. Equal-weighting the two classes reduced malicious F1 to 67.09%. The natural prevalence was retained for the operational confusion counts and all headline replay measurements.

Offline replay reconstructed the identical confusion counts from checksum-pinned capture and reference prefixes with signature analysis disabled. Both policies assigned their maximum weighted-vote score, approximately 1.0, to every malicious flow and the same 2,981 benign flows. The release threshold of 0.9976 required all three component votes. It was a weighted vote cutoff, with no probability interpretation. The full ROC yielded 0.5095 AUC and zero recall at every cutoff with an FPR of 1% or lower. A monotonic calibration map preserves a score tie and thus cannot separate these flows. The historical component evidence also shows near-chance ROC AUCs, so recovering performance solely through ensemble weighting has weak support.

The reference join uses unique directional flow identity, connection start, directional packet counts, and duration. The release pipelines use the malicious label at class index 1 and apply the fitted per-model imputation and optional log and scaling steps. CIC reference parity and matching validate the tested projections and examples. The reference labels still depend on publisher annotations and can exclude unmatched traffic. Our cross-capture measurements cannot isolate all causes of the observed distribution shift.

The new experiment added 8,000 benign and 8,000 malicious development flows sampled from capture 43, for 42,188 development flows across ten recordings or CIC slices. Sixteen candidates crossed four feature sets with two estimator families and optional capture/class weighting. Every round left an entire development group out and purged shared rounded feature vectors from its fitting fold. The operating target was at least 80% recall at at most 1% FPR, equivalent to at most one false alert per 100 benign flows. No trial met both conditions. The balanced-accuracy fallback chose log-transformed Logistic Regression with source-context features removed. Its development balanced accuracy was 82.51%, but its FPR was 34.95%. This threshold was frozen before external scoring and is a research measurement only.

| Cohort and model | Acc. | Prec. | Recall | F1 | Bal. acc. | MCC | Spec. | FPR | FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Kenjiro + Somfy / release and optimized | 97.50% | 97.50% | 100% | 98.73% | 50.95% | 0.1364 | 1.91% | 98.09% | 0% |
| Kenjiro + Somfy / retrained | 97.50% | 97.50% | 100% | 98.73% | 50.99% | 0.1387 | 1.97% | 98.03% | 0% |
| Quarantined cohort / release and optimized | 33.46% | 33.46% | 100% | 50.14% | 50.01% | 0.0082 | 0.02% | 99.98% | 0% |
| Quarantined cohort / retrained | 0.02% | 0.01% | 0.02% | 0.01% | 0.02% | −0.9995 | 0.02% | 99.98% | 99.98% |

**Subsequent integrity finding.** The earlier cohort designated as new recordings contains a mislabeled packet-identical alias. The numerical results below are retained as a historical record of that invalid evaluation. The next section reports the corrected holdout.

The release and retrained confusion counts on the diagnostic cohort were respectively 116,040 / 2,981 / 58 / 0 and 116,040 / 2,979 / 60 / 0 in TP / FP / TN / FN order. On the new recordings they were 59,765 / 118,873 / 24 / 0 and 13 / 118,870 / 27 / 59,752. The new set used the first bounded recordings from malware capture 17 and Somfy capture 7-1. The latter uses recording-level benign provenance. Its Zeek file supplies connection structure and has no per-flow binary label field. The recordings were excluded from the development candidate, but 112,945 flows on the new recordings shared rounded vectors with development. This is capture separation within one dataset, with known feature recurrence. The two capture results show that the candidate flagged 118,860 of 118,884 Somfy benign flows and missed 59,752 of 59,765 attacks on capture 17. Its ROC AUC of 0.00027 and expected calibration error of 0.778 show severe ranking and calibration failure on this particular pairing. Reversing scores after seeing those labels would require a separate new evaluation.

![Figure 14. Matched confusion-rate comparisons and diagnostic ranking curves.](figures/optimization/generalization-correction.png)

In Kenjiro, benign and malicious classes had the same medians of one forward packet, zero duration and zero first payload bytes. Across the diagnostic cohort, 93,394 flows lay in rounded raw feature groups that contained both labels. In the quarantined prefix, most flows labeled benign also had the one-packet, zero-duration, zero-payload pattern, unlike the two-packet median of the prior Somfy recording. These measurements support substantial class overlap and capture dependence in current features. Neither the groups nor the publisher labels support treating millions of similar flows as independent environments. Additional development data should cover diverse benign and malicious behavior within the same capture environments. Additional grouping or features that bring independent context to otherwise similar flows may also be necessary.

No policy detected the known Slammer flow in the ML-only replay. Release, optimized and retrained models flagged 0, 9 and 10 of 38 set6 flows respectively. Flow-level truth is unavailable for set6. All three missed all 30 paired FTP-Patator flows across two capture slices. On benign CIC Monday, the retrained candidate flagged 134 of 6,680 flows versus 49 for the release and 251 for the old optimization candidate. The trial failed the development constraint and the new capture check. We retained the deployed artifact and used the dashboard to surface its measured limitations.

<!-- pagebreak -->

## Full dataset expansion

We read all eight original labeled CIC-IDS2017 tables spanning Monday through Friday. The archive contained 3,119,345 input rows. Label and protocol checks left 2,829,047 eligible rows. Removing 502,669 exact duplicate rows and 334,468 rows with conflicting labels on identical modeled vectors yielded 1,991,910 unique usable flows. The new processing retained the verified 21-feature schema. It cached compact Parquet shards and kept the raw archive outside version control.

We reserved 15,494 rows with rounded vectors shared by previously inspected diagnostic captures. The outer 80/20 assignment kept each rounded vector on one side. Logistic Regression, Random Forest and Histogram Gradient Boosting each fitted on 1,581,489 rows. The 394,927-row test contained 67,154 malicious rows. Five held-day development folds selected thresholds for ten configurations. The expanded raw study fitted three separate 45-feature pipelines on 123,594 publisher-matched flows after duplicate removal, conflicting-label exclusion, and capture/class caps. It evaluated 24 classifier configurations and four hard-vote alternatives.

A source identity audit found that the alleged Somfy 7-1 prefix and the real malware 7-1 prefix had identical SHA-256 and reconstructed flow identities. They disagreed on 118,865 labels. We quarantined that source and invalidated the previously reported pooled capture evaluation. The new holdout uses four other recordings and contains 37,522 malicious and 244 benign matched flows. The clean version excludes 25,030 rows sharing rounded vectors with the new raw fits. All ML comparisons disabled signature analysis.

| Verified evaluation | True positive | False positive | True negative | False negative |
| --- | ---: | ---: | ---: | ---: |
| IoT-23 release | 37,521 | 33 | 211 | 1 |
| IoT-23 expanded raw vote | 37,461 | 19 | 225 | 61 |
| IoT-23 expanded CIC forest | 37,482 | 158 | 86 | 40 |

The new raw vote improved pooled balanced accuracy from 93.24% to 96.03% and reduced benign false alerts from 13.52% to 7.79%. MCC declined from 0.9273 to 0.8507. It missed all 41 paired Gafgyt flows, while the release detected all 41. This result favors retaining the release for ordinary scans. Expanded CIC models recovered all 30 paired FTP-Patator diagnostic flows, though the expanded forest incorrectly flagged 39 of 244 paired benign flows in the two slices. The expanded raw vote flagged no Slammer or set6 flows.

![Figure 15. Verified independent captures show a loss of recall in Gafgyt capture 60-1.](figures/expansion/independent-capture-tradeoffs.png)

<!-- pagebreak -->

## Learning curves and dataset scale

We evaluated eight true boosting fits from 10,000 to 1,581,489 training rows on the same held-out CIC benchmark. Balanced accuracy declined from 87.96% to 78.16% between those endpoints under the frozen threshold. The expanded CIC forest attained 86.78% balanced accuracy on 373,759 shared test rows after exclusion of the archived forest's training-vector overlap. The earlier forest reached 97.96% on that same cohort. More training traffic increased documented coverage, including real FTP-Patator and SSH-Patator examples, while leaving broader detection effectiveness unresolved. In ML-only replay, the expanded forest and boosting models flagged the verified Slammer flow. On set6 they flagged 29 and 28 flows, respectively. Per-flow labels for set6 are unavailable.

![Figure 16. Actual boosting runs across eight fitting sizes. Every point uses the same CIC test cohort and frozen decision threshold.](figures/expansion/measured-learning-curves.png)

A separate offline Parquet export streams the legacy feature schema with the same flow state machine. Its two complete real capture outputs, on Somfy 7-2 and Torii 20-1, matched in-memory extraction. The dashboard displays original, retained, fitted, and evaluation counts separately, plus actual learning curves and excluded-source provenance. Large enriched CIC PCAP reprocessing and independently labeled benign environments beyond the verified scenarios remain future work.

## Adaptive policy selection and fresh capture evaluation

The release's 0.997581 cutoff is applied to weighted binary votes. Its two largest weights sum to 0.742217, so all three components must vote positive. On set6, the three individual models flagged 9, 8, and 28 flows, and the maximum fused score was 0.629910. Neither the release nor the adaptive candidate flagged a set6 flow. Individual flags lack flow-level ground truth in this recording. For Slammer the release components were individually below their cutoffs and the singleton model scored 0.000218. The expanded CIC forest and boosting models flagged both Slammer and an ordinary singleton UDP control. These replays demonstrate architectural suppression and weak transport coverage in different cases. The two FTP-Patator slices gave 0 of 30 detections for both ensembles. The expanded CIC forest detected all 30 and flagged 39 of 244 paired benign flows.

We evaluated 24 configurations using five capture-group folds across 123,594 development rows. Strategies included weighted votes, two transport routes, two packet-length routes, sigmoid and isotonic soft voting, and two regularized logistic stackers. The calibration and stacking fits used three inner group folds within each outer training partition. Component hyperparameters remained fixed. The eligible two-voter LR/RF candidate selected on capture-balanced accuracy, MCC, and F1 used equal weights and required both votes. Its pooled development recall and FPR were 99.12% and 0.78%. Repeated parameterizations produced 11 distinct thresholded decision vectors. Sigmoid calibration increased the operating false-positive burden, while isotonic and stacking alternatives lost substantial recall. Historical forensic captures stayed outside policy selection.

![Validation recall and false-positive tradeoffs on the five development folds.](figures/adaptive/trial-tradeoffs.png)

A frozen evaluation used 57,687 label-matched flows from an unseen CTU Mirai recording prefix and 1,986 flows from two publisher-designated normal environments. The 59,673 flows include 57,686 positives, of which 57,685 are port-scan flows. Forty-five unmatched Mirai flows are outside the metric denominators. The normal environments provide scenario-level labels. The release counted TP 57,685, FP 1, TN 1, FN 1, and the adaptive rule counted TP 57,681, FP 0, TN 1,987, FN 5. The candidate removed one false alert, missed four more labeled scan flows and failed the predeclared per-behavior recall preservation gate. Both missed the single C&C-Mirai flow. No production replacement was made. ML-only is the default scan, with Suricata separately enabled by the analyst. [IoT-23v2 Mirai recording](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-IoT-Malware-Capture-52-1/) · [University DNS](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-4-only-DNS/) · [Controlled web](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-25/)

On the historical 37,766-flow evaluation, the release detected 41 of 41 C&C-HeartBeat flows, the adaptive LR/RF candidate detected zero, and capture-balanced HGB detected 40. The respective macro recall values across all three behavior labels were 66.67%, 33.32%, and 65.84%. All three missed the single FileDownload example. Malicious UDP is still underrepresented with five development examples and no positives in the fresh evaluation. Generalization to other attack behaviors and malicious UDP remains unresolved.

![Rare-family outcomes for the Gafgyt C&C-HeartBeat cohort.](figures/adaptive/rare-family-recall.png)

Five held-development-day folds selected a size-specific threshold for each of four expanded CIC boosting fits. On identical held-out feature vectors, recalibration changed balanced accuracy from 87.96% to 85.15% at 10,000 fitting rows, from 80.91% to 84.26% at 100,000, from 79.28% to 77.68% at 500,000, and from 78.16% to 87.43% at 1,581,489. The largest fit led the recalibrated runs and remained 0.53 percentage points below the smallest fit at the frozen operating point. The size effect depends on the threshold procedure. The evaluation preserves the original same-dataset split.

![The effect of threshold recalibration on four observed training sizes.](figures/adaptive/threshold-learning-curves.png)
