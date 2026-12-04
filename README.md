# Machine Learning for Network Traffic Forensic Analysis

Ali Rabeea and Mitchell Calapai · UMass Amherst CS 565 Computer Security

This offline research tool reconstructs TCP and UDP flows from raw PCAP or PCAPNG files and ranks them for forensic investigation. Investigators can review endpoints, timing, packet counts, and model scores, then export findings and take an endpoint-and-time filter into Wireshark. Model flags are hypotheses that require independent review.

## Install

Run from the repository root with Python 3.11 or later. The evaluated environment used Python 3.11.17 and scikit-learn 1.9.1. The constraints install the direct dependency versions used for the reported experiments. Serialized models require the exact scikit-learn release recorded in their JSON sidecars.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -c configs/experiment-constraints.txt
python -m pip check
cs565-forensics --help
python -m pytest -q
```

## Run the investigation workspace

```bash
python -m streamlit run app/main.py
```

Open the loopback URL shown by Streamlit. Upload a PCAP or PCAPNG file, choose a primary model and optional comparison models, then select **Analyze Capture**. Capture Analysis shows packet coverage, protocol counts, activity, prediction scores, and flagged endpoints. Flow Explorer provides search, sorting, pagination, and prediction and endpoint filters. Flow Investigation keeps observed fields, predictions, and the copyable Wireshark filter visible in one place. Export and Reports provides per-model CSV, JSON, HTML, and comparison files. The two most recent analyses are stored only in the current browser session.

The release includes genuine grouped Logistic Regression, Random Forest, and Histogram Gradient Boosting models. Boosting is recommended based on grouped validation F1. All three have published validation-based operating points. Inference runs offline with the pinned dependencies and requires no retraining. Set `CS565_MODELS=models/course` explicitly to use a local training run.

![Capture analysis of the original CIC-IDS2017 Monday excerpt](presentation/assets/dashboard.png)

[Flow explorer](presentation/assets/flow-explorer.png) · [Flow investigation](presentation/assets/demo-inspection.png) · [Model performance](presentation/assets/performance.png) · [Mobile overview](presentation/assets/mobile.png)

## Optional offline signature analysis

Install Suricata and `suricata-update` through your platform's package manager. On Ubuntu ARM64 use `sudo apt install suricata suricata-update`. On macOS use `brew install suricata`. If Homebrew does not supply `suricata-update`, install the upstream updater into the project virtual environment. Run `suricata-update` with permission to write its data directory and archive the resulting ET Open rules file alongside its upstream version and SHA-256. Point the app at a trusted local YAML config and the resulting merged rules file. [Suricata rule management](https://docs.suricata.io/en/latest/rule-management/suricata-update.html)

```bash
export CS565_SURICATA_CONFIG=/etc/suricata/suricata.yaml
export CS565_SURICATA_RULES=/var/lib/suricata/rules/suricata.rules
python -m streamlit run app/main.py
```

On macOS, use the config location under `$(brew --prefix)/etc/suricata` and the actual updater output path. The YAML needs a regular `eve.json` output with alert events enabled and no log prefix or EVE threading. Set `HOME_NET` and `EXTERNAL_NET` to the monitored network and direction appropriate to the capture. Alerts that depend on network scope can change when these variables change. Use an alerts-only EVE configuration for large files. [Suricata EVE configuration](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html)

The app checks configuration and loaded rules before running Suricata offline and reports the engine version, loaded rule count and exact rules file digest. The dashboard displays ML flags, signature alerts, and combined findings in separate panels. Signature matches stay independent of ML scores and metrics. Use `cs565-forensics analyze --signatures` to include signature evidence and combined counts in the CLI JSON sidecar.

See the [capture-day and independent IoT-23 evaluation](docs/GENERALIZATION.md) for the candidate ML results and the verified Slammer and set6 replays.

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
