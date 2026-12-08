# CIC-IDS2017 provenance

The Canadian Institute for Cybersecurity at the University of New Brunswick produced CIC-IDS2017 from five days of captured lab traffic in July 2017. Original resources include PCAPs and feature tables with benign, brute-force, DoS, DDoS, scan, web, infiltration, bot, and Heartbleed labels. The broader release and its labeling design are described by Sharafaldin et al. [Official dataset](https://www.unb.ca/cic/datasets/ids-2017.html) [Original paper](https://doi.org/10.5220/0006639801080116)

The publisher offers access through a registration form. The executable acquisition route uses a pinned public mirror of the original release. It verifies the labeled archive's SHA-256 and records source range and hashes for the captures. Original ZIP members remain intact. [Pinned distribution](https://huggingface.co/datasets/bencorn/CICIDS2017/tree/811c007f08d693a8a8b4226c197c138391806ce6)

| Material | Source and verification |
|---|---|
| `GeneratedLabelledFlows.zip` | Original TrafficLabelling CSVs. SHA-256 `7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a`. |
| `Monday-bounded.pcapng` | First 67,108,864 bytes of the original Monday file, with only the incomplete final block dropped. SHA-256 `3c9593ed5c99230e2a74645fc380f498953214c99bc6fa1cd42a2373f88b0e9d`. |
| `Tuesday-bounded.pcapng` | Original bytes 2,000,004,424–2,125,833,543 inclusive plus the first 92 bytes for section/interface headers. The derived capture retained 93,971 packet records. SHA-256 `78b37f6c29880a260c9423399865cf43bc8b65c341567f42cace3a62fc064db2`. |

Use the labeled archive containing identifiers and protocol, `GeneratedLabelledFlows.zip`. The alternate `MachineLearningCSV.zip` distribution omits metadata needed for protocol eligibility and pair validation. Files named `.pcap` by the distribution may contain PCAPNG bytes.

## Cohort and quality rules

The reproducible course sample contains 100,000 eligible TCP/UDP rows drawn with seeded uniform priorities from the six Wednesday through Friday tables. Monday and Tuesday were excluded by CSV filename before sampling and model training. With that holdout design, Tuesday FTP and SSH brute-force classes are outside the training cohort. Headers are normalized to snake case. The documented duplicate forward-header column is outside the feature allowlist. Duplicate modeled headers fail validation. Empty labels are counted and excluded. Unrecognized non-empty labels stop preparation. Recognized labels are canonicalized while the original label text remains separately available. Source row and capture membership are retained for error analysis.

Negative values, infinities, and nonnumeric values become missing. Rows without a coherent positive packet count are excluded. Median imputation, optional log transform, and scaling occur after the split. Invalid rates at zero duration remain missing until imputation. IPs, ports, protocols, timestamps, filenames, row identifiers, and labels are excluded from predictors.

| Prepared label | Rows |
|---|---:|
| BENIGN | 70,616 |
| DoS Hulk | 12,526 |
| PortScan | 8,587 |
| DDoS | 6,892 |
| DoS GoldenEye | 558 |
| DoS slowloris | 299 |
| DoS Slowhttptest | 293 |
| Bot | 104 |
| Web Attack - Brute Force | 84 |
| Web Attack - XSS | 33 |
| Infiltration | 6 |
| Heartbleed | 1 |
| Web Attack - SQL Injection | 1 |

The raw counts, exclusions, invalid cells, sample, and hashes are machine-readable in `results/experiments/course/dataset.json`. Synthetic captures are used for deterministic engineering tests only.

For the December follow-up, `Tuesday-late-bounded.pcapng` uses bytes 4,000,001,608–4,125,830,727 from the same pinned original file, with its first 92 bytes supplying the section/interface blocks. The excerpt is disjoint from the earlier Tuesday sample. Its SHA-256 is `79651b6235c124f0ad47ca484d96dcaf871eb41ca58a891b4b280594011c6fa4`. It was held out of all training and threshold selection. The compatibility matrix additionally uses two Wireshark sample captures for unlabeled parser and inference verification. Their URLs, hashes, and results are in `reports/paper/CAPTURE_FOLLOWUP.json`.

## Final optimization cohorts

Grouped development uses the original IoT-23 development selection plus 2,996 strictly matched benign Wednesday and Thursday CIC prefixes. Monday and both Tuesday diagnostic slices remained outside fitted partitions. New untouched labeled evaluation used publisher prefixes from IoT-23v2 capture 33-1 (Kenjiro) and honeypot capture 7-6 (Somfy). The manifests pin source paths, bounded byte counts and hashes. The preparation code uses structural flow matching, validates per-source checksums and trims incomplete capture records. The new untouched cohort contained 116,040 malicious and 3,039 benign matched flows. [Independent capture manifest](../configs/optimization-independent.json) [Matching method and class counts](FINAL_OPTIMIZATION.md)

## Full labeled corpus and capture audit

The full CIC labeled archive and additional raw-capture preparation are documented with exact file, eligibility and fit counts in [Dataset expansion](DATASET_EXPANSION.md). The audit found a publisher packet-prefix identity collision under the two IoT-23 `7-1` names. The purported honeypot prefix is quarantined, and the earlier pooled evaluation is excluded from active dashboard comparisons.

The additional reserved evaluation used a bounded IoT-23v2 Mirai 52-1 prefix and two CTU normal-traffic scenarios. The inputs have pinned packet and label hashes. Malicious labels use unique flow matches. The normal scenarios use publisher capture-level labels. The new cohort contributes no malicious UDP coverage. The quarantined Somfy 7-1 alias remains excluded. [Source manifests and selection boundaries](ADAPTIVE_ENSEMBLE.md)
