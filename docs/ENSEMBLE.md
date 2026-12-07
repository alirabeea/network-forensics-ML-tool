# Scanner and unified ML ensemble

## Run a scan

Run `./scripts/setup.sh` once, then `./scripts/start.sh`. Upload a PCAP or PCAPNG on **Scan** and click **Analyze Capture**. **Results** shows one deduplicated findings table. **Investigate** links flow and packet evidence to Wireshark. **Reports** exports a self-contained HTML report, JSON summary, classified-flow and finding CSVs, and separate technical evidence. **Advanced Settings** contains experimental manual combinations, operating points, path overrides and limits. **Technical Details** provides the benchmark and engine status.

## Selected policy

The scanner extracts flow and payload summaries once. The frozen policy combines binary votes from IoT-23 Logistic Regression, the IoT-23 plus CIC-IDS2017 Random Forest, and IoT-23 Histogram Gradient Boosting. Their weights are about 0.3721, 0.3701 and 0.2578, proportional to their inner out-of-fold F1 scores. The threshold of 0.997581 makes the deployed policy require all three votes. The score is an agreement fraction. A missing or incompatible required input abstains; the scanner preserves evidence from the other components without substituting a benign decision. Bundle checksums are pinned in the policy.

The singleton classifier contributes packet-level evidence only when a single supported packet corresponds to its flow. Benign-reference Isolation Forest ranks remain auxiliary. The routed stack candidates could not produce complete nested validation scores, and adding anomaly ranks to the unrestricted stack performed worse than the selected vote. The original CIC models and alternate versions remain available in Advanced Settings. Related versions of one classifier do not get extra default votes. Suricata runs independently. [Frozen policy](../models/release/ensemble.json)

## Validation and independent replay

We used 23,894 development flows across six capture/device groups from the established IoT-23v2 and matched CIC Wednesday datasets. Five outer GroupKFold splits evaluated candidate combination families. Within each outer training split, group-held-out inner predictions fitted calibration, validation weights and stacking. Fold fits removed repeated rounded vectors of the relevant schema. Base hyperparameters and component operating cutoffs came from the earlier studies on this development domain, so outer comparisons still carry prior development selection history. Candidate cutoff selection used outer out-of-fold scores only. The joint validation target was at least 95% recall and at most 1% FPR. The comparison then prioritized F1 among eligible policies when the joint constraint was infeasible. Diagnostic and independent outcomes played no role in the final choice.

| Model or candidate | Development F1 | Recall | False-positive rate |
|---|---:|---:|---:|
| IoT-23 Logistic Regression | 99.02% | 99.98% | 1.17% |
| Mixed Random Forest | 98.48% | 99.93% | 1.80% |
| IoT-23 Histogram Gradient Boosting | 68.59% | 100% | 54.53% |
| Equal hard vote | 99.01% | 99.93% | 1.15% |
| Selected validation-weighted vote | 99.03% | 99.97% | 1.15% |
| Calibrated soft vote | 68.81% | 100% | 53.97% |
| Stack | 94.45% | 90.97% | 0.995% |
| Stack with anomaly ranks | 90.88% | 89.85% | 4.69% |

The selected vote had 14,804 true negatives, 172 false positives, three false negatives and 8,915 true positives in development. Its PR-AUC was 0.981. The near tie with the strongest individual model leaves little measured development benefit. A stack reduced false positives at the cost of recall. Nested validation took approximately 23 seconds on this machine. [Machine-readable comparison, class and packet slices, and PR curves](../reports/paper/ENSEMBLE_EVIDENCE.json)

The two untouched scenarios were the publisher's Okiru and Somfy recordings, selected before policy evaluation. Of 119,607 structurally labeled rows, 4,198 full-schema rounded recurrences with development were removed. On the remaining 115,409 rows, the frozen ensemble had 55 TN, 0 FP, 0 FN and 115,354 TP. Accuracy, precision, recall, F1 and PR-AUC were 1.0. Individual IoT-23 Logistic Regression and mixed forest tied these thresholded counts. New boosting produced one FP. All attack rows came from one Okiru recording, only 55 benign rows were available, and no five-or-more-packet attack flow survived pairing. The result is evidence for this cohort and gives limited information about the operating false-positive rate or unrelated attack families. Fusion took about 3 ms after the model scores were computed. [Untouched capture and label hashes](../configs/ensemble-independent.json)

In the earlier Hajime replay, the selected policy reached 99.97% F1 with 100% recall and 2.06% FPR. On the CIC Monday paired benign slice it flagged 49 of 6,680 flows. It missed all 30 FTP-Patator attacks in the two previously inspected Tuesday slices with zero FPs in those slices. Pure ML flagged zero flows in Slammer and set6. Suricata independently produced two Slammer alerts joined to one flow and 42 set6 alerts joined to 17 flows. The tested HTTP and redirects traces had checksum-only diagnostics, which remain in the technical evidence. DNS and the harmless single UDP packet produced no flags. [Capture replay evidence](../reports/paper/ENSEMBLE_REPLAYS.json)

## Counts and reproducibility

The flagged share divides combined unique flagged flows by extracted flows evaluated by at least one engine. A flow must have both engines available and no alerts to enter the unflagged count. Missing coverage remains visible. Unmatched packet findings appear separately and stay outside the flow denominator. Capture checksum diagnostics keep their original records and stay outside threat totals.

```bash
./scripts/setup.sh
.venv/bin/python scripts/prepare_raw_ml.py --download
.venv/bin/python scripts/prepare_raw_ml.py --download \
  --manifest configs/ensemble-independent.json --source data/raw/ensemble \
  --output data/processed/ensemble-independent
.venv/bin/python scripts/validate_ensemble.py \
  --independent data/processed/ensemble-independent/cohort.parquet
.venv/bin/python scripts/replay_ensemble.py --cic --signatures \
  --capture "$HOME/Downloads/slammer.pcap" --capture "$HOME/Downloads/set6.pcap"
```

The validation script also requires the labeled CIC-IDS2017 archive and a pinned Wednesday capture prefix. Acquire the archive with `.venv/bin/cs565-forensics acquire --output data/raw` and the Wednesday prefix through `.venv/bin/python scripts/augment_raw_ml.py --download`. Validation writes its candidate and evidence files under `results/experiments/ensemble`. The version-controlled policy is used during scans, and training is never invoked by the dashboard.
