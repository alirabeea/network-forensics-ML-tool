# Dataset expansion and retraining

## What fitted

| Study | Classifier | Rows in each final fit |
| --- | --- | ---: |
| Original CIC 80/20 stratified | Logistic Regression, Random Forest, Histogram Gradient Boosting | 80,000 each |
| Original CIC duplicate-grouped | Same three | 79,999 each |
| Original raw IoT-23v2 | Same three | 23,192 each |
| Deployed mixed raw/CIC component | Random Forest | 23,894 |
| Previous grouped optimization | Logistic Regression, Random Forest, Histogram Gradient Boosting | 26,188 each |
| Raw and previous optimized packet specialists | Singleton Histogram Gradient Boosting | 18,303 each |
| Original and optimized anomaly rankers | Benign-only Isolation Forest | 14,274 and 17,270 respectively |
| Committed capture correction pilot | Selected Logistic Regression | 42,188 |
| Local pre-expansion capture-balanced pilot | Three exploratory flow classifiers | 38,941 each |
| **Expanded CIC** | **Logistic Regression, Random Forest, Histogram Gradient Boosting** | **1,581,489 each** |
| **Expanded publisher-paired raw captures** | **Logistic Regression, Random Forest, Histogram Gradient Boosting** | **123,594 each** |

The ensemble weights or vote gates use development predictions. There is no additional supervised fit for the hard-vote ensemble itself. Archived validation sizes can differ from actual fit sizes. The original 23,894 figure describes the earlier ensemble validation and mixed forest. The next optimization's fitted flow bundles used 26,188. The archived correction's selected estimator refit used 42,188. We could not verify 36,647 as the final fit count of a committed model. See archived split and sidecar evidence and the new Training Data screen.

## Complete CIC labeled archive

Eight original CSV members cover Monday through Friday. The verified local mirror contains the complete published labeled archive. It has 3,119,345 parsed input rows. Removing 288,602 empty labels and 1,696 unsupported protocols gives 2,829,047 eligible rows. Exact normalized predictive vectors account for 502,669 repeated rows beyond the first. A further 334,468 rows belong to exact vectors that carry both binary labels. The prepared corpus keeps 1,991,910 rows with known labels and unambiguous exact vectors. This includes all 14 attack labels represented in the archive, with individually reported counts. The exact-vector conflict rule measures insufficient distinction in the chosen features. It does not establish which source rows were mislabeled.

Preparation reads one CSV in chunks, projects the previously verified 21-feature intersection, and writes compressed Parquet shards verified by SHA-256. The merge phase reads compact feature keys across shards and materializes at most one input CSV shard at a time. A rerun reuses verified shards. The complete retained table remains local. In this run the compressed archive was about 271 MiB, the compact eligible shards about 146 MiB, and the deduplicated table about 124 MiB.

The expanded training run reserved another 15,494 rows with rounded vectors shared by the historically inspected Monday and Tuesday PCAP diagnostics. It put 1,581,489 rows in fitting and 394,927 in the locked test, assigning all rows sharing a rounded vector to the same partition. The five inner validation folds held out a recording day from the 120,000-row tuning sample and purged rounded overlaps from that fold’s fitting side. Ten configurations were tested. The outer split measures discrimination on unseen rounded vectors within the same dataset and dates. The independent IoT results separately measure transfer to other captures.

## Raw capture integrity and expansion

The archived malware capture CTU-IoT-Malware-Capture-7-1 and the file served under CTU-Honeypot-Capture-7-1 have different download hashes because the downloads ended at different lengths. Their analyzed 120,000-packet prefixes have the same SHA-256. They produce the same 118,979 flows. The 118,884 figure is the count matched to Zeek, not the total extracted count. All 118,884 matched directional flow identities and raw-feature fingerprint sequences agree, and 118,865 binary labels conflict. Both begin July 20, 2018 UTC, while the advertised honeypot recording is dated July 3, 2019.

We excluded the honeypot alias and invalidated the pooled historical `fresh_capture` result. The original evidence remains versioned for inspection. The raw preparation path checks recording dates and rejects duplicate packet prefixes within a manifest run. The holdout evaluator additionally checks source prefix hashes against archived development and diagnostic sources. All 2,996 missing generic `label` values in the earlier mixed table were from strict Wednesday and Thursday CIC pairs. Their original field contained `BENIGN`, their detail agreed, and their binary target was zero. Future augmentation fills the generic field from the earlier canonical evidence.

Four additional pinned development captures supply Kenjiro, IRCBot and Mirai evidence. The expanded raw study considered 315,812 eligible rows before exact deduplication, dropped 139,054 repeats and 1,095 conflicting-label rows, and retained 175,663 before capture/class caps. Each of the three raw flow classifiers fitted on 123,594 rows after the 50,000-per-capture-and-class cap. The archived trial evidence includes 24 classifier configurations and four hard-vote combinations. Five capture-family folds, duplicate-purged fitting, class and capture weighting, feature ablation, balanced accuracy and MCC preceded independent scoring. The selected ensemble is a unanimous vote from the expanded Logistic Regression and Random Forest. It met the 1% FPR and 95% recall targets in grouped development.

The clean capture holdout reserves publisher recordings 35-1, 49-1, 60-1 and the complete Somfy 7-2 recording. Its 37,766 verified matched rows include 244 benign and 37,522 malicious flows. This is a within-dataset capture holdout with some malware-family recurrence. An additional view removes 25,030 rows that share a rounded feature vector with a new raw fitted model. The original-prevalence cohort and the fixed 488-row equal-class diagnostic remain available. These filters do not add labels to unmatched PCAP flows. See [publisher documentation](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/) and [pinned manifest](../configs/discrimination-iot23.json).

## Effects on detection

| Verified fresh IoT-23 cohort | TP / FP / TN / FN | Balanced accuracy | MCC | FPR | Recall |
| --- | --- | ---: | ---: | ---: | ---: |
| Release ensemble | 37,521 / 33 / 211 / 1 | 93.24% | 0.9273 | 13.52% | 99.997% |
| Expanded raw ensemble | 37,461 / 19 / 225 / 61 | 96.03% | 0.8507 | 7.79% | 99.84% |
| Expanded CIC Logistic Regression | 37,480 / 106 / 138 / 42 | 78.22% | 0.6566 | 43.44% | 99.89% |
| Expanded CIC Random Forest | 37,482 / 158 / 86 / 40 | 67.57% | 0.4882 | 64.75% | 99.89% |
| Expanded CIC boosting | 37,522 / 150 / 94 / 0 | 69.26% | 0.6194 | 61.48% | 100% |

The expanded raw ensemble avoided fourteen false alerts but missed all 41 labeled Gafgyt attacks in capture 60-1. The release detected all 41. Both left all 48 matched benign Somfy flows unflagged. After removing shared raw-fit fingerprints, the raw candidate still raised balanced accuracy from 88.92% to 93.69%, with 59 candidate misses to one for the release. The ML-only Slammer and set6 replays gave zero flags for the expanded raw ensemble. Expanded CIC forest and boosting each flagged the single verified Slammer flow. The expanded CIC classifiers flagged 10, 29, and 28 of the 38 set6 flows, respectively. Flow-level truth remains unavailable there. The forest’s 64.75% false-positive rate on the verified IoT cohort rules out deployment based on those replays. The expanded CIC models detected all 30 paired FTP-Patator diagnostic flows. Expanded CIC Random Forest also flagged 39 of the 244 paired benign flows in those slices. The diagnostic exclusion removes the paired rounded vectors from fitting. Other flows with the same attack family and collection environment remain available in the full archive.

CIC boosting’s learning experiment actually fitted at 10,000, 25,000, 50,000, 100,000, 250,000, 500,000, 1,000,000, and 1,581,489 rows. Balanced accuracy ranged from 87.96% at 10,000 rows to 78.16% at the full size, under the same model family, cutoff, and locked test. More data did not consistently improve this operating point. We retained the deployed model. The new six bundles are research artifacts with recorded hashes. Suricata remained disabled in all comparisons.

## Reproduce

```bash
.venv/bin/python scripts/prepare_expanded_cic.py
.venv/bin/python scripts/train_expanded_cic.py
.venv/bin/python scripts/prepare_raw_ml.py --download --manifest configs/discrimination-iot23.json \
  --source data/raw/discrimination --output data/processed/discrimination-dev --split dev --complete
.venv/bin/python scripts/train_discrimination.py --raw-development data/processed/raw-ml/cohort.parquet \
  --cap 50000 --output results/experiments/discrimination-expanded --models models/discrimination-expanded
.venv/bin/python scripts/prepare_raw_ml.py --download --manifest configs/discrimination-iot23.json \
  --source data/raw/discrimination --output data/processed/discrimination-clean-test --split test --complete
.venv/bin/python scripts/evaluate_expanded_cic.py
.venv/bin/python scripts/render_expansion.py
```

Previous prepared inputs are documented in [Dataset](DATASET.md) and [Final optimization](FINAL_OPTIMIZATION.md). The evaluation also uses the redacted audit derived from the quarantined files, produced by `scripts/audit_expansion_integrity.py`. The verified frozen rows and integrity evidence ship in [DATASET_EXPANSION.json](../reports/paper/DATASET_EXPANSION.json).

For full saved PCAPs, `.venv/bin/python scripts/stream_capture_features.py INPUT.pcap OUTPUT.parquet` streams the legacy schema and preserves timeout direction in an on-disk SQLite index. It reuses a complete, checksum-verified output on reruns. An interruption resumes at the file boundary. The application upload limits continue to apply to browser scans. The offline CLI has a 16 GiB file limit and a separate active-flow memory bound. Complete Somfy 7-2 and Torii 20-1 exports matched the ordinary extractor on all records. Full five-day CIC PCAP acquisition and extraction, roughly 51 GB published, were outside this run's data-transfer and processing budget. The enriched contextual raw models continue to use explicit, checksum-pinned packet prefixes where a full capture was impractical. [Streaming parity measurements](../reports/paper/EXPANSION_STREAM_CHECKS.json)
