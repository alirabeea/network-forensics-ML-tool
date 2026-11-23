# Machine Learning for Network Traffic Forensic Analysis

**CS 565 Computer Security final project** · Ali Rabeea and Mitchell Calapai

The project will help analysts review packet captures by classifying network flows as benign or malicious and surfacing flows for forensic review.

## Current status

The initial scaffold includes an installable Python package, an import test, project documentation, and a Streamlit status page. Dataset preparation, PCAP processing, model training, and forensic analysis are planned.

## Planned analysis

CIC-IDS2017, published by the Canadian Institute for Cybersecurity at the University of New Brunswick, provides packet captures and labeled flow CSVs for benign and attack traffic collected over five days in July 2017. [Official dataset description](https://www.unb.ca/cic/datasets/ids-2017.html)

The planned pipeline is PCAP upload → flow extraction → feature preprocessing → machine-learning classification → forensic analysis dashboard → export. The project will compare Logistic Regression, Random Forest, and Gradient Boosting for binary classification.

## Repository layout

| Path | Purpose |
| --- | --- |
| `app/` | Streamlit entry point |
| `src/network_forensics/` | Python package with modules reserved for the analysis pipeline |
| `configs/`, `scripts/`, `tests/` | Configuration, reusable commands, and tests |
| `data/`, `models/`, `results/` | Local datasets, trained models, and experiment outputs |
| `reports/`, `presentation/` | Course deliverables and forensic reports |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [dataset](docs/DATASET.md), [experiments](docs/EXPERIMENTS.md), and [milestones](docs/MILESTONE_STATUS.md) |

## Local setup

Use Python 3.11 or later. From the repository root, create and activate a virtual environment and install the project with its development dependencies.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Launch the Streamlit page.

```bash
python -m streamlit run app/main.py
```

Run the tests.

```bash
python -m pytest
```

## Course deadlines

- **Mid-project** — November 30, 2026
- **Final** — December 9, 2026
