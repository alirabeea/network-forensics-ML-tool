# Capture-day generalization and external replay

The experiment found no candidate suitable for replacing the published default. Experimental boosting improved F1 on the subset of IoT-23 that could be labeled confidently, with a higher false-positive rate. None of the candidates met the pre-existing validation target of at least 95% recall and at most 1% false-positive rate.

## Baseline diagnosis

- The archived 100,000-row cohort contained 75,336 distinct exact feature vectors, 26,979 rows in repeated exact groups, and 199 exact feature groups with conflicting labels. The original grouped split kept rounded feature duplicates apart but shared canonical connection keys across partitions for 4,672 holdout rows. This documents residual session dependence. It does not establish how much of the tabular score that dependence explains.
- On ARM64, the pinned Monday replay reproduced the 6,680 structurally paired flows and passed the 21-feature parity gate. Tuesday reproduced 119 pairs in 454 extracted flows (26.21% coverage). The deployed boosting model missed all 14 FTP-Patator pairs at both 0.5 and 0.754194 and produced zero false positives among 105 matched benign flows. The later published replay missed all 16 paired attacks. Tuesday's FTP family was absent from original training, and parity passed on the matched records. Score ranking, feature support and attack-family shift matter in addition to the cutoff.
- Feature order and artifact checksum are verified at load time. The supported models use class 1 for malicious. Numeric projection converts negative, nonnumeric and infinite values to missing, and the model uses its training-fold median imputer. Rates are missing when duration is zero. The 21 existing inputs are directional counts, legacy-compatible lengths, rates and timing. Addresses, ports, absolute timestamps and identifiers are outside that allowlist. PCAP direction uses first observed transport sender. Duration and interarrival measurements are in microseconds, and rates are per second. Match coverage limits how widely conditional parity can be generalized.
- The Wireshark Slammer capture has one UDP packet and a 376-byte transport payload, zero duration, no reverse packets and two undefined rates. Baseline boosting scored 0.56372, below its 0.75419 cutoff. Its size is within the course cohort range, and the model has no payload semantics. The Bootcamp set6 capture had 738 packets and 38 flows. Its median duration and flow IAT mean were 360,417 and 47,731 μs, versus 31,162 and 11,457 μs in the sampled course cohort. Nine of its 38 flows had undefined byte rates, versus 119 of 100,000 course rows. All three baselines flagged zero flows in each capture. These comparisons are descriptive and do not identify a causal feature. No verified flow-level labels were available for set6.
- The grouped baseline's tabular precision, recall, F1 and FPR were 99.43%, 97.91%, 98.66% and 0.23% for boosting, with 14,091 TN, 33 FP, 123 FN and 5,754 TP. The historical cohort and validation scores remain available under `reports/paper`.

## Capture-day experiment

Use the checksum-pinned CIC archive and the README preparation and Monday schema verification commands. This run reused the uniform 100,000-row course sample, which was drawn across eligible days before fitting. All fitting, imputation, scaling, feature selection and class weighting occur after recording assignment. Friday and Thursday each include multiple file members and are grouped by day. Wednesday and Friday are the training recordings and form leave-one-day-out search folds. Thursday is independent of estimator fitting and supplies the threshold and release gate. The folds are different days within one lab environment. Monday, Tuesday, both named diagnostic captures and IoT-23 were excluded from candidate selection.

The grid compared full and size/count feature sets, with and without class weighting, and restricted model capacity. Logistic Regression selected the 12 size/count features. Both ensembles selected all 21. An unconstrained F1 threshold is retained in each **experimental** bundle when the joint validation constraints cannot be met. The selection summary returns null when all candidates fail the release gate.

| Experimental model | Training F1 | Thursday precision | Thursday recall | Thursday F1 | Thursday FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| Logistic Regression | 89.78% | 2.30% | 89.52% | 4.49% | 19.11% |
| Random Forest | 88.81% | 1.56% | 95.16% | 3.07% | 30.23% |
| Histogram Gradient Boosting | 95.05% | 1.90% | 77.42% | 3.72% | 20.04% |

This is direct evidence of a recording-day generalization gap even within CIC-IDS2017. Two training recordings and one validation recording give weak coverage for unseen attack families, networks and prevalence. Calibration on an additional independent development recording, training on broadly labeled raw captures, and calibrated out-of-distribution abstention remain unvalidated. The app indicates insufficient timing evidence on single-packet flows, and the diagnostic script provides missingness, quantiles and observed-range comparisons. These checks are descriptive.

```bash
cs565-forensics train-by-capture \
  --prepared data/processed/cic2017-course \
  --manifest configs/capture-day-partitions.json \
  --compatibility results/experiments/course/compatibility.json \
  --output results/experiments/capture-day
```

The output directory must be new. The experimental bundles can be passed explicitly to `analyze --model`. The app's release defaults are based on the historical benchmark.

## Independent external evaluation

The supplied expert-labeled Zeek records for the IoT-23 Capture 3-1 recording were joined to raw-PCAP extraction on unique directional 5-tuple and start microsecond. Matching also required identical directional packet counts and duration agreement within one microsecond. Only explicit benign and malicious labels were accepted. Of 496,959 packets, 489,567 contributed to supported analysis. Only 3,981 of 94,668 extracted flows could be labeled under this gate (4.21% coverage). This subset contained 2,774 benign and 1,207 malicious rows, covering C&C and horizontal port scans. Results apply to this selected subset of one recording. No operating points were chosen using this capture. [IoT-23 source and labels](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-3-1/)

| ML model | Precision | Recall | F1 | FPR | PR-AUC (AP) | ROC-AUC | TN / FP / FN / TP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Published Logistic Regression | 89.73% | 24.61% | 38.62% | 1.23% | 0.5099 | 0.5055 | 2740 / 34 / 910 / 297 |
| Published Random Forest | 99.83% | 99.92% | 99.88% | 0.07% | 0.9983 | 0.9995 | 2772 / 2 / 1 / 1206 |
| Published Boosting | 99.72% | 88.73% | 93.91% | 0.11% | 0.9850 | 0.9926 | 2771 / 3 / 136 / 1071 |
| Experimental Logistic Regression | 36.59% | 99.92% | 53.43% | 75.34% | 0.9834 | 0.9984 | 684 / 2090 / 1 / 1206 |
| Experimental Random Forest | 43.31% | 100% | 60.44% | 56.96% | 0.9981 | 0.9994 | 1194 / 1580 / 0 / 1207 |
| Experimental Boosting | 95.04% | 100% | 97.46% | 2.27% | 0.9966 | 0.9990 | 2711 / 63 / 0 / 1207 |

The experimental boosting threshold increased recall by 11.27 percentage points and increased false positives from 3 to 63. The validation failure and limited independent coverage rule out promoting it. The published forest score on one external recording is insufficient for changing the release default.

Use `scripts/evaluate_iot23.py` with `--capture`, `--labels`, `--output` and one `--model` argument per frozen artifact. Use `scripts/diagnose_capture_ml.py` with `--capture`, `--prepared`, `--output` and up to six `--model` paths for endpoint-level scores and descriptive feature drift. The evidence file contains detailed counts, model and input hashes, and timings.

## Diagnostic signatures

- **Slammer**. With public destination subnet included in the operator's monitored network, Suricata 7.0.3 and the tested ET Open snapshot matched payload rule 2102003 rev 9 on frame 1, correlated to F00000001. With the default private-only `HOME_NET`, the same packet produced zero alerts. This difference is caused by the rule's network scope. The published models flagged zero, experimental boosting and forest flagged one each, and experimental logistic regression flagged zero. Experimental thresholds had already been frozen.
- **set6**. The published boosting model flagged zero. Suricata emitted 34 alerts, linked to 17 distinct flows. Fifteen flows had an ET MALWARE LokiBot rule hit. Other matches included executable or HTA download evidence. The combined count was 17 findings and 21 flows unflagged. No independent per-flow set6 labels were available to measure precision or recall. Experimental boosting and forest flagged 3 and 25 flows respectively, and experimental logistic regression flagged zero. [Bootcamp capture provenance](https://github.com/mchow01/Bootcamp)
- The capture analysis and signature scan run offline. The app renders raw EVE evidence with rule identity, time, endpoints and packet filter. An ambiguous tuple/time match remains a separate packet finding. ML metrics are computed directly from the model scores and labels.

The IoT-23 signature-only and combined evaluation used the same matched cohort and the private-network rule policy. Suricata emitted 50,488 raw alerts across the full capture in 26.65 seconds, including configuration validation and rule loading. The metrics below use correlated alerts on the labeled flows. They include all loaded rule categories, including informational policy matches. A binary any-alert rule is a broader evidence policy than a malware-specific rule. These measured tradeoffs apply only to the matched reference labels.

| Evidence criterion | Precision | Recall | F1 | FPR | TN / FP / FN / TP |
| --- | ---: | ---: | ---: | ---: | --- |
| Signature alone | 44.44% | 30.82% | 36.40% | 16.76% | 2309 / 465 / 835 / 372 |
| Published boosting or signature | 70.73% | 93.70% | 80.61% | 16.87% | 2306 / 468 / 76 / 1131 |
| Experimental boosting or signature | 70.34% | 100% | 82.59% | 18.35% | 2265 / 509 / 0 / 1207 |

The genuine Wireshark HTTP, DNS, and redirects PCAPNG controls each produced zero signature alerts. A synthetic negative control used a harmless UDP payload on the same destination port as Slammer under the same monitored-network rule policy. It produced zero signature alerts. The test rules file concatenated the publisher's `emerging-*.rules` files from the Suricata 7.0.3 ET Open snapshot and loaded 51,862 rules. The publisher's archive digest, merged rules digest, configuration digests, diagnostic model scores, full metric breakdowns and runtimes are in [GENERALIZATION_EVIDENCE.json](../reports/paper/GENERALIZATION_EVIDENCE.json). The Wireshark and Bootcamp diagnostic files are public offline samples. [Wireshark examples](https://wiki.wireshark.org/SampleCaptures#viruses-and-worms)
