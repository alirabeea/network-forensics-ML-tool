# Implementation and verification

## Reproduced workflows

- Installed the package and dependencies on Python 3.11.17. The training sidecars record versions and the trusted model SHA-256.
- Downloaded the original 283,876,488-byte CIC-IDS2017 labeled archive and bounded packet ranges. Dataset and capture checksums are in `DATASET.md` and local acquisition manifests.
- Matched 6,680 original reference rows for Monday and 119 for Tuesday. The 21-feature compatibility gate passed for each paired cohort. Agreement is conditional on structural and identity matching.
- Tuned six pipelines on 100,000 real labeled rows. Validation selected Histogram Gradient Boosting under the grouped protocol. Random Forest produced slightly higher held-out F1, while the grouped boosting model had lower false-positive rate and lower fit time.
- Recomputed the tabular metrics from saved scores and generated figures. Replayed both genuine capture excerpts through the deployed model. Monday's matched benign FPR was 0.314%. On the Tuesday matched cohort, 0 of 14 FTP-Patator labels were flagged and none of 105 benign labels were flagged.
- The final suite passed 28 tests, including two genuine-capture integrations. Recontainerizing Tuesday as classic PCAP preserved all 454 extracted flows.
- Verified explicit CLI exports and browser downloads on the running Streamlit app. Genuine file-upload, inspection, and download session was recorded for the Tuesday excerpt.
- The Git repository includes the selected model bundle and publication figures. Full training runs and row-level outputs remain in local Git-ignored folders when reproduced.

## Where to find evidence

| Artifact | Local path |
|---|---|
| Prepared source and hashes | `data/processed/cic2017-course/` and `data/raw/*-capture-provenance.json` |
| Six fitted pipelines and metadata | `models/course/standard/` and `models/course/grouped/` |
| Selection, cohort, and training logs/metrics | `results/experiments/course/{training,dataset,compatibility}.json` |
| Reportable tables, errors, and charts | `results/figures/course/` |
| Raw matched outcomes | `results/experiments/course/pcap-monday/` and `pcap-tuesday/` |
| Investigation exports | `reports/forensic/runs/monday/` and `tuesday/` |
| Publication PDF and reproducible source | `reports/paper/CS565-Research-Paper.pdf` and `reports/paper/PAPER.md` |
| Presentation, recording, and narration | `presentation/` |

Large local inputs and generated runs are ignored by Git. Aggregate metrics and figures for grading are published alongside the paper. Use README commands to regenerate all local model and experiment artifacts.

## Limitations and recovery

Tuesday paired coverage was 26.21% and its paired attack count was 14. The source data and evidence support the specific slice outcome, with limited evidence on unseen attacks. Assessing generalization across modern environments would require independent, labeled captures from those environments. Avoid tuning to the two published holdout slices while treating them as independent tests.

A human-presented team video remains outstanding. The slide-by-slide narration and genuine demonstration capture are ready for team recording. Follow the recording procedure in `presentation/NARRATION.md` and submit according to the course instructions.
