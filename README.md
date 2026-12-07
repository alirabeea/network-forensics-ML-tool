# Machine Learning for Network Traffic Forensic Analysis

Ali Rabeea and Mitchell Calapai · UMass Amherst CS 565 Computer Security

This offline research tool reconstructs TCP and UDP flows from raw PCAP or PCAPNG files and ranks them for forensic investigation. Investigators can review endpoints, timing, packet counts, and model scores, then export findings and take an endpoint-and-time filter into Wireshark. Model flags are hypotheses that require independent review.

## First-time setup

```bash
git clone https://github.com/alirabeea/network-forensics-ML-tool.git
cd network-forensics-ML-tool
git switch fix/ml-generalization
./scripts/setup.sh
```

The branch switch selects the pre-merge release for review.

Setup requires Python 3.11 or newer and internet access for initial dependencies and rules. The tested platform is Apple Silicon macOS with Homebrew and Python 3.11.17. On macOS, install [Homebrew](https://brew.sh/) and put `brew` on your PATH. Setup finds the prefix with `brew --prefix` and installs Suricata when needed. On Debian or Ubuntu, install system packages before setup using `sudo apt update && sudo apt install suricata suricata-update`. Platform package installation may require administrative permission. Subsequent setup runs reuse the virtual environment and validated rules. The pinned scikit-learn release matches the shipped model sidecars.

## Start application

```bash
./scripts/start.sh
```

Open the loopback URL shown by Streamlit. Upload a PCAP or PCAPNG file, choose a primary model and optional comparison models, then select **Analyze Capture**. Capture Analysis shows packet coverage, protocol counts, activity, prediction scores, and flagged endpoints. Flow Explorer provides search, sorting, pagination, and prediction and endpoint filters. Flow Investigation keeps observed fields, predictions, and the copyable Wireshark filter visible in one place. Export and Reports provides per-model CSV, JSON, HTML, and comparison files. The two most recent analyses are stored only in the current browser session.

The shipped grouped Histogram Gradient Boosting model remains the general default. For comparison choose the IoT-23 research Logistic Regression, Random Forest, or Histogram Gradient Boosting model, or the forest trained on IoT-23 plus paired CIC-IDS2017 traffic. The IoT-23 forest led its capture-group validation and detected the held-out scan cohort, with elevated false positives on enterprise traffic. The mixed forest reduced those false positives on a new benign CIC excerpt. **Additional ML evidence** enables the singleton-packet classifier and benign-reference anomaly ranks. Inference runs offline with saved artifacts and needs no retraining. [ML results, limitations, and reproduction commands](docs/RAW_CAPTURE_ML.md)

![Capture analysis of the original CIC-IDS2017 Monday excerpt](presentation/assets/dashboard.png)

[Flow explorer](presentation/assets/flow-explorer.png) · [Flow investigation](presentation/assets/demo-inspection.png) · [Model performance](presentation/assets/performance.png) · [Mobile overview](presentation/assets/mobile.png)

## Offline signature analysis

Setup uses the official updater to download Emerging Threats Open and merge Suricata's bundled event rules. It validates the YAML, required metadata, EVE alert output and loaded rule count before saving the active paths in the ignored `.runtime/suricata/config.json`. It keeps a validated bundle during a rule refresh and replaces the active configuration only after the new bundle passes validation. The managed policy covers public and private unicast traffic, with `HOME_NET` excluding multicast and `EXTERNAL_NET=any`. [Suricata rule management](https://docs.suricata.io/en/latest/rule-management/suricata-update.html)

Start checks the saved configuration without downloading rules. When ready, signature detection is enabled by default. The advanced panel shows the selected paths, version, rule count and recorded provenance. Turn off **Run offline signature detection** for ML-only analysis. Missing or invalid Suricata configuration also allows ML-only analysis and produces an explicit warning.

```bash
# Refresh the managed rules on demand
./scripts/setup.sh --update-rules

# Show the actual paths and revalidate the active local configuration
.venv/bin/python -m network_forensics.forensics.local_setup check

# Advanced override for a trusted installation, before starting
export CS565_SURICATA_EXECUTABLE=/path/to/suricata
export CS565_SURICATA_CONFIG=/path/to/suricata.yaml
export CS565_SURICATA_RULES=/path/to/suricata.rules
./scripts/start.sh
```

Explicit overrides take precedence, then validated saved settings, then platform discovery and documented system locations. A single rules file declared by an explicitly selected YAML is used when no rules override is supplied. The YAML must provide one regular, unthreaded `eve.json` output with alerts enabled. Unset the overrides and rerun setup to recover the managed configuration. Completed scans, skipped scans and failed scans display separate statuses. [Suricata EVE output](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html)

Signature alerts include rule IDs, messages, timestamps and packet links when available. Combined findings deduplicate correlated flows and keep unassociated evidence separate. Capture checksum diagnostics remain visible in the alert table and exports and are excluded from the combined count. Signature matches can include informational policy hits and require investigation. All ML models score independently of this engine. See the [sample results and replay commands](docs/SURICATA_VERIFICATION.md).

## Acquire and prepare CIC-IDS2017

The pinned public mirror contains the original UNB labeled flow archive and captures. Acquisition downloads the archive and two bounded capture excerpts. For an existing official archive, supply its local path to the prepare and reference commands. [UNB dataset and access form](https://www.unb.ca/cic/datasets/ids-2017.html)

```bash
cs565-forensics acquire --output data/raw --capture Monday --capture Tuesday
cs565-forensics prepare \
    --dataset data/raw/GeneratedLabelledFlows.zip \
    --source-url https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/811c007f08d693a8a8b4226c197c138391806ce6/csvs/GeneratedLabelledFlows.zip \
    --output data/processed/cic2017-course --limit 100000 --seed 565 \
    --exclude-capture Monday --exclude-capture Tuesday
cs565-forensics verify-schema --capture data/raw/Monday-bounded.pcapng \
    --dataset data/raw/GeneratedLabelledFlows.zip --reference-prefix Monday \
    --output results/experiments/course/compatibility.json
```

## Train and evaluate

Both five-fold studies tune Logistic Regression, Random Forest, and Histogram Gradient Boosting. The standard split uses 80/20 stratification. The grouped split targets 80/20 while keeping rounded feature groups together. Training writes six fitted pipelines and their metadata, per-fold search results, split assignments, thresholds, predictions, and timing data. Use a separate prepared dataset with a smaller sample and `--budget 1` for development.

```bash
cs565-forensics train --prepared data/processed/cic2017-course \
    --compatibility results/experiments/course/compatibility.json \
    --output results/experiments/course --models models/course \
    --protocol both --budget 5 --seed 565 --jobs 1

cs565-forensics evaluate --run results/experiments/course --output results/figures/course

MODEL=$(python -c 'import json; from pathlib import Path; p=Path("models/course"); m=json.loads((p/"recommended.json").read_text()); print(p/m["protocol"]/(m["model"]+".joblib"))')

cs565-forensics evaluate-pcap --capture data/raw/Monday-bounded.pcapng \
    --dataset data/raw/GeneratedLabelledFlows.zip --model "$MODEL" \
    --reference-prefix Monday --output results/experiments/course/pcap-monday

cs565-forensics evaluate-pcap --capture data/raw/Tuesday-bounded.pcapng \
    --dataset data/raw/GeneratedLabelledFlows.zip --model "$MODEL" \
    --reference-prefix Tuesday --timestamp-resolution minute \
    --output results/experiments/course/pcap-tuesday

CS565_REAL_TESTS=1 python -m pytest -q
```

## Analyze a capture

The same pipeline is available without the browser. These commands use the published model and the excerpts acquired above.

```bash
MODEL=models/release/grouped/hist_gradient_boosting.joblib
cs565-forensics demo --capture data/raw/Tuesday-bounded.pcapng \
    --model "$MODEL" --output reports/forensic/runs/tuesday

cs565-forensics analyze --capture data/raw/Monday-bounded.pcapng \
    --model "$MODEL" --output reports/forensic/runs/monday

cs565-forensics export --analysis reports/forensic/runs/tuesday \
    --output reports/forensic/runs/tuesday-export
```

Override default artifact folders with `CS565_MODELS` or `CS565_RESULTS`. Joblib loads Python objects. Only place artifacts you created or obtained from a trusted source in the local model directory.

## Repository and troubleshooting

| Path | Contents |
|---|---|
| `src/network_forensics/` | Capture reader, feature extraction, preprocessing, training, evaluation, and exports |
| `app/main.py` | Local Streamlit investigation interface |
| `tests/` | Unit, end-to-end, and opt-in genuine-capture tests |
| `data/raw/`, `data/processed/` | Local source and prepared data |
| `models/release/` | Three grouped pipelines, provenance, and validation feature importance |
| `models/course/`, `results/` | Local training runs and regenerated results |
| `reports/`, `presentation/` | Paper, forensic exports, slides, and recording materials |

- Missing models require the `verify-schema` and `train` commands. A checksum or version mismatch requires restoring the matching bundle or retraining.
- Empty, malformed, and packet-record-truncated captures produce explicit errors. Unsupported traffic and snaplen-truncated packets are counted and skipped. Export a complete TCP or UDP capture if no supported flows remain.
- Analysis accepts up to 128 MiB, 1.5 million packet records, and 150,000 flows. Use size-bounded excerpts for larger captures. Cutting through a session can change the reconstructed features.
- Inference runs locally and uses the versioned extractor. The reader supports TCP/UDP over IPv4 and IPv6, including ordinary IPv6 hop-by-hop, routing, and destination options. IPv4/IPv6 fragments, IPsec, jumbograms, and non-TCP/UDP traffic are skipped and counted.
- The training traffic comes from a 2017 research environment. New networks, encrypted traffic, incomplete captures, and unseen attack families can change score distributions. An unlabeled upload has no measured detection accuracy.

The lower false-positive profile reduced the grouped boosting holdout from 33 to 23 false alerts, with recall changing from 97.91% to 97.04%. The original Tuesday cohort had 14 paired FTP-Patator misses. Boosting also missed all 16 paired FTP-Patator flows in a later, disjoint Tuesday slice. These are explicit research limitations. Model Performance shows both protocols, validation calibration, class support, confusion matrices, PR/ROC curves, and the raw-capture evidence.

Reproduce the follow-up from the published-protocol score files generated by `train`.

```bash
cs565-forensics acquire --output data/raw --capture Tuesday-late
python scripts/analyze_operating_points.py
python scripts/audit_capture_compatibility.py --fetch-wireshark
CS565_REAL_TESTS=1 CS565_EXTRA_CAPTURES=1 python -m pytest -q
```

Published figures and aggregate tables are in `reports/paper/`. Rebuild the paper PDF with `python -m pip install '.[paper]'` and then `python scripts/render_paper.py`. The final presentation and team recording instructions are in `presentation/`.

More details are in [architecture](docs/ARCHITECTURE.md), [dataset provenance](docs/DATASET.md), [experiments](docs/EXPERIMENTS.md), [milestones](docs/MILESTONE_STATUS.md), and [implementation status](docs/IMPLEMENTATION_STATUS.md).

The mid-project deadline is November 30, 2026 at 11:59 PM EST. The final deadline is December 9, 2026 at 11:59 PM EST.
