# Raw-capture machine learning

The follow-up trained real ML models from original IoT-23v2 packets. A validation-selected forest caught previously missed horizontal scans in a separate Hajime recording. Its false-positive rate rose on CIC-IDS2017, so the app retains the original grouped boosting default and shows the new models as an explicit research choice. Suricata is absent from the feature, training and scoring paths. [IoT-23v2 publisher and labeling methodology](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/)

## Diagnosis and dataset choices

The 21-input release uses directional lengths, counts, duration and timing. On one-packet flows rates are undefined and the baseline pipeline imputes them using training data. Transport body structure, TCP flags, protocol and neighboring flow activity were outside the training contract. A one-packet UDP worm need not look unusual in length alone. FTP-Patator was excluded from the original training days. The existing reference parity tests passed, so the observed low scores do not implicate a changed feature order or an inversion of benign and malicious labels. The baseline threshold and class-distribution audit remain documented separately. [Historical audit](GENERALIZATION.md)

IoT-23v2 provided raw PCAP and expert Zeek labels that could be joined under a common parser. The check requires a unique directional five-tuple and microsecond start, identical directional packet counts, and duration within one microsecond. The publisher-designated benign device logs required the same structural gate. The prepared cohort keeps its original capture and attack detail. All acquisition hashes, source URLs and bounds are pinned in the manifest. Hajime and Mirai used bounded publisher byte prefixes with the trailing incomplete record removed. Samples from FTP-Patator, Slammer and set6 never entered fitting, selection or calibration. The earlier Muhstik recording was replayed separately. [Capture manifest](../configs/raw-ml-iot23.json)

| Source considered | Decision |
| --- | --- |
| CIC-IDS2017 | Kept the original trained models and replayed paired raw reference flows for cross-dataset transfer. [Publisher](https://www.unb.ca/cic/datasets/ids-2017.html) |
| CSE-CIC-IDS2018 | A future source of raw PCAP and logs. The published CSV input is CICFlowMeter, and this run did not validate a raw-flow label join. [Publisher](https://www.unb.ca/cic/datasets/ids-2018.html) |
| UNSW-NB15 | Includes a worm class and ground truth. The original packet archive is about 100 GB, and this run did not establish row-level raw pairing. [Publisher](https://research.unsw.edu.au/projects/unsw-nb15-dataset) |
| CTU-13 | Full-payload public PCAPs omit the ordinary and background counterpart. Useful for an additional positive cohort with separately justified labels. [Publisher](https://www.stratosphereips.org/datasets-ctu13) |
| CICIoT2023 | Valuable for UDP flooding and IoT diversity. Its derived CSV rows use a different aggregation process. Raw capture label alignment was outside this run. [Publisher](https://www.unb.ca/cic/datasets/iotdataset-2023.html) |

The first follow-up fitted on 23,192 rows with up to 8,000 per recording/class. Of 8,918 malicious rows only **two were UDP**. The 14,274 benign rows contributed only **63 TCP** examples. Both malicious UDP rows were singleton flows. The TCP-heavy attack and UDP-heavy benign support offer a direct explanation for the poor transport-domain transfer. Several captures published as malware sessions had no structurally matched attack flow in the selected slice. Unmatched traffic was excluded. An infected-host scenario designation alone does not establish that a particular flow is malicious.

## Feature and evaluation protocol

The 45-input flow schema adds protocol, TCP flags and header sizes, true transport bytes, counts of data-bearing packets, first-packet and first nonempty payload statistics, and a trailing 60-second initiator activity window. Each payload summary uses up to 256 actual bytes and stores only entropy, printable fraction, zero fraction and a length. Empty payloads record zero statistics. Traffic addresses and ports serve as transient keys for counts of prior flows, distinct peers and distinct destination ports. Actual IPs, port numbers, filenames, capture IDs, label fields and signature results stay outside the predictive inputs. Context resets at capture start, and the ordered start-time computation uses only earlier records in that window.

Five capture-group folds separated recording families or devices. Fold-local median imputation and Logistic Regression scaling used training data only. Hyperparameter search and the score cutoff used out-of-fold predictions and malicious F1, with a joint validation target of 95% recall and 1% FPR. Rounded-feature recurrences of each candidate's schema were removed from fitting folds when present in that validation fold. The frozen scored holdout excluded 72 rows sharing the full enriched feature fingerprint with development. Scores for each model's own schema-disjoint subset are separately retained. Related flows and recurring behavior within an unseen capture still induce dependence. We also ran a separate row-stratified 80/20 benchmark with 18,553 training and 4,639 test rows and five training folds. It shared all capture groups and 3,305 rounded-feature test rows with training, so its forest F1 of 99.72% is a same-capture comparison.

## Independent IoT-23 capture replay

| Classifier | Accuracy | Precision | Recall | F1 | FPR | FNR | TN / FP / FN / TP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Original Logistic Regression | 2.55% | 12.50% | 0.00086% | 0.00172% | 0.23% | 99.999% | 3046 / 7 / 116557 / 1 |
| Original Random Forest | 2.55% | Undefined | 0% | 0% | 0% | 100% | 3053 / 0 / 116558 / 0 |
| Original Boosting | 2.55% | 10.00% | 0.00086% | 0.00172% | 0.29% | 99.999% | 3044 / 9 / 116557 / 1 |
| IoT-23-trained Boosting, 21-feature ablation | 99.95% | 99.95% | 99.999% | 99.97% | 2.03% | 0.00086% | 2991 / 62 / 1 / 116557 |
| New Logistic Regression | 99.95% | 99.95% | 100% | 99.97% | 2.06% | 0% | 2990 / 63 / 0 / 116558 |
| New Random Forest | 99.95% | 99.94% | 100% | 99.97% | 2.13% | 0% | 2988 / 65 / 0 / 116558 |
| New Boosting | 99.94% | 99.94% | 100% | 99.97% | 2.19% | 0% | 2986 / 67 / 0 / 116558 |

All 116,558 positive rows belong to a horizontal scan in the unseen Hajime capture. The true event diversity is far smaller than the row count. The 21-feature ablation shows that the training-domain change accounts for most of this gain. The 45-input forest led grouped validation at 99.64% F1, 99.98% recall and 0.43% FPR. It uses 120 trees, depth 8, minimum leaf size 2, no weighting, and threshold 0.642724. Searching and fitting took about 8.6 seconds, with 55 ms to score 119,611 already-extracted rows. Its OOF Brier score was 0.111. Its observed FPR on Hajime benign rows alone was 6.58%. The independent aggregate also missed the target of at most 1% FPR. [Full evidence and PR curve points](../reports/paper/RAW_ML_EVIDENCE.json)

The forest correctly flagged the 116,557 malicious singleton flows with zero flags among 617 matched benign singletons. In the 2–4 packet cohort it detected the one malicious example and flagged 64 of 2,359 benign flows. The 5+ packet cohort contained 77 benign rows and no matched malicious examples, so it cannot establish longer-flow recall. The separate 9-feature packet model repeats the singleton headline on this capture. **All of its held-out positive packet patterns recur in development at the nine-input resolution.** Its schema-disjoint holdout contained only 404 benign rows. It is an optional analytic score, and its headline provides no evidence for unseen packet signatures. Routing the singleton model into the flow classifier produced the same aggregate confusion counts as the forest and was not deployed. Benign-fit Isolation Forest used a 0.99 rank for review and produced 412 false-positive flags on 3,053 benign rows. The dashboard shows rarity separately.

## Frozen diagnostic and transfer replays

| Capture or cohort | Original grouped boosting | New Logistic Regression | New forest | New boosting |
| --- | ---: | ---: | ---: | ---: |
| Slammer (1 flow) | 0 flagged | 0 | 0 | 0 |
| set6 (38 flows) | 0 flagged | 9 | 15 | 28 |
| Original FTP-Patator (14 attacks, 105 benign) | 0 TP / 0 FP | 3 / 1 | 3 / 8 | 14 / 10 |
| Later FTP-Patator (16 attacks, 139 benign) | 0 TP / 2 FP | 4 / 13 | 4 / 30 | 16 / 36 |
| CIC Monday (6,680 benign) | 21 FP | 920 | 1,398 | 1,849 |
| Wireshark HTTP (2 flows) | 0 flagged | 1 | 2 | 2 |
| Wireshark redirects (48 flows) | 0 flagged | 0 | 0 | 0 |
| tcpdump DNS (1 flow) | 0 flagged | 0 | 0 | 0 |
| Harmless UDP port 1434 (1 flow) | 0 flagged | 0 | 0 | 0 |

Slammer remains an ML miss. The new forest's score was 0.000019 and the packet model scored 0.000218 at its independent cutoff of 0.430853. Set6 remains unlabeled at flow level. The packet model scored and flagged nine set6 singleton flows, and the anomaly model ranked 28 above its threshold. Neither count establishes precision. The previously inspected IoT-23 Muhstik replay also exposes the transfer issue. The new forest found all 447 labeled positives and flagged 613 of 858 benign flows at its fixed threshold. The captures support a scan-focused result and diagnostic gains. They do not establish general-purpose network intrusion detection. [Frozen scores, metrics and confusion counts](../reports/paper/RAW_ML_REPLAYS.json)

## Reproduce

```bash
./scripts/setup.sh
.venv/bin/python scripts/prepare_raw_ml.py --download
.venv/bin/python scripts/train_raw_ml.py
.venv/bin/python scripts/train_raw_ml.py --standard-80-only
.venv/bin/python scripts/replay_raw_ml.py --cic-filenames \
  --capture "$HOME/Downloads/slammer.pcap" --capture "$HOME/Downloads/set6.pcap"
./scripts/start.sh
```

The training default writes local experimental bundles under `models/raw-ml/`. The release bundles are pinned independently, so retraining does not replace the active artifacts. The setup command checks all nine bundled artifacts. The app exposes seven selectable flow classifiers and two optional evidence models. A packet score has a frame reference only for a single-packet flow. These optional scores do not affect the supervised flow vote or the combined signature counts.

## Second experiment with CIC augmentation

The development distribution motivated a separate forest trained on the same IoT-23 development rows plus a fresh Wednesday CIC-IDS2017 prefix. A minute-bounded directional identity required exact packet counts, directional byte totals and duration. Individual pairs also had to pass each of the 21 legacy feature checks. This retained 702 Wednesday benign examples, including 226 TCP flows. The same procedure selected 2,294 benign flows from a fresh Thursday capture prefix, which supplied no fitting or tuning data for either forest. Removing seven rounded-feature recurrences left 2,287 independent benign test flows for the new models.

| Frozen model | TN | FP | FPR on Thursday |
| --- | ---: | ---: | ---: |
| Original grouped CIC boosting | 2,287 | 0 | 0.00% |
| IoT-23-only forest | 1,661 | 626 | 27.37% |
| IoT-23 plus Wednesday forest | 2,285 | 2 | 0.087% |

The original CIC baseline used precomputed rows from the Thursday collection, so Thursday is independent of both new forests only. Recall is undefined because the paired Thursday slice contains no malicious flow. The mixed forest used six available capture groups and five training folds. Validation selected threshold 0.327021 with 98.48% F1, 99.93% recall and 1.80% FPR. A repeat of the already evaluated IoT cohort detected 116,558 of 116,558 attack flows with 63 false positives. This repeat measures a regression on previously inspected data. The app offers the mixed forest as a research option while the original model remains the default.

The mixed forest flagged eight of 38 set6 flows, missed the single Slammer flow, and missed all 30 FTP-Patator pairs with zero false positives in the two FTP slices. It flagged 52 of the 6,680 Monday benign flows and zero flows in the public HTTP, redirects and DNS controls or the harmless UDP control. The reduction in alert burden came with weaker FTP detection than the unaugmented model. [Frozen diagnostic scores](../reports/paper/RAW_ML_REPLAYS.json)

Run `.venv/bin/python scripts/augment_raw_ml.py --download` after preparing IoT-23 and acquiring the pinned CIC label archive. [Pinned Wednesday and Thursday byte ranges](../configs/raw-ml-cic-prefixes.json) · [Evaluation and confusion counts](../reports/paper/RAW_ML_AUGMENTATION.json)

## Signature comparison

In the browser's hybrid set6 replay, the original ET Open rules yielded 42 alerts across 17 correlated flows. The frozen IoT-23 forest had eight ML-only and seven overlapping flags. Suricata supplied ten additional signature-only flows. The union contained 25 of the 38 flows. These counts are separate from the labeled ML evaluations and do not provide ground truth. [Signature configuration and historical replay](SURICATA_VERIFICATION.md)
