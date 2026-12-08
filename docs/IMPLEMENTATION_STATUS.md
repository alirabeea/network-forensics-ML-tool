# Implementation and verification

## November baseline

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

## December verification

The full suite passed 35 tests, including five genuine capture integrations. Chromium verified the recommended model and compared all three pipelines across two independent uploads, retained the correct result model in exports, copied the Wireshark filter, downloaded the HTML/JSON/CSV outputs, and exercised invalid-header and unsupported-link errors. The dashboard was checked at desktop and 430-pixel viewport widths.

- The updated decoder preserves all 21 model feature definitions and the published feature-contract hash. Tests cover common IPv6 option headers, fragments, malformed packet lengths, limits, and unsupported traffic.
- The three tracked grouped pipelines verified their fitted schema and SHA-256 and completed the capture-matrix replay. The interface allows the analyst to review any model individually, inspect agreement across models, and export the model outputs with shared capture provenance.
- The follow-up replay confirmed 2 flows from the independent Wireshark classic PCAP and 48 from its independent redirects PCAPNG. It also replayed original Monday, Tuesday, and the later disjoint Tuesday excerpt. The exact source URLs and file fingerprints are in `reports/paper/CAPTURE_FOLLOWUP.json`.
- All three classifiers missed the 16 paired FTP-Patator flows in the later slice at their deployed thresholds. Boosting's lower-FPR profile reduced the paired false positives from two to one while still missing all 16 attacks.
- `reports/paper/OPERATING_POINTS.json` and `tables/operating_points.csv` publish the frozen profiles, both historical protocols, class support, calibration, group-bootstrap intervals, and held-out confusion counts. The earlier evidence file remains available in its original form.
- The revised dashboard and screenshots use actual browser interaction with genuine captures. The updated silent recording is a demonstration asset. The human team narration and course submission still remain outstanding.

## Capture-day follow-up

The recording-day training experiment and external replay are implemented. No candidate met the capture-day validation release gate. Setup now provisions and validates ET Open automatically on macOS. The dashboard and exports record signature evidence and combined findings with checksum diagnostics retained separately. See the [automated setup replay](SURICATA_VERIFICATION.md) and [earlier evaluation and limitations](GENERALIZATION.md).

## Final optimization review

Model Performance and the search dashboard report labeled results, real trials, score curves, matrix orientation and abstentions. The research candidate loads from five additional pinned bundles and can be replayed offline. Fresh capture results exposed severe false-alert behavior for both ensembles in Kenjiro, while Monday favored the deployed policy. The candidate is available for study. A generalizable ML improvement remains open. [Final verification and diagnostics](FINAL_OPTIMIZATION.md)

## Workspace redesign

The application shares a responsive dark workspace across Scan, Results, Investigate, Model Performance and Reports. Scan setup is separate from the active result. The console records the selected mode, actual engine outcome, thresholds, coverage, and finding counts with each export.

The browser replay used real Slammer and set6 captures and a locally validated Suricata 7.0.3 ruleset. Slammer produced two signature alerts for one flow in Hybrid and no ML flags in either mode. The instrumented Suricata executable recorded zero invocations from switching off signatures through downloading the ML-only report. Re-enabling signatures restored the genuine alerts. Set6 produced 34 raw signature alerts across its 38 reconstructed flows. The application keeps raw alerts and unique flagged-flow totals distinct.

The expanded pytest run passed 79 tests across application, extraction, inference, evaluation, and native EVE parity. The optional tcpdump DNS control was deselected because its capture was unavailable. Both Wireshark signature controls and the original CIC capture tests passed. Chromium checked scan selection and replacement, missing and failed signature engines, report downloads, navigation state, investigation clipboard, all performance sections, interactive trial views, and viewport widths of 1920, 1440, 1280, 1024, 768 and 390 px. A separate Chromium check downloaded a valid Plotly PNG.

Setup and startup were exercised on ARM64 Ubuntu with Python 3.12. The project validated a local Suricata 7.0.3 configuration and reported an occupied port before launching. Setup also completed without Suricata by leaving the ML-only mode available. See the [browser screenshot gallery](screenshots/README.md) and [user guide](USER_GUIDE.md).

## Full labeled dataset follow-up

All eight CIC tables were ingested. Each expanded CIC classifier used 1,581,489 fitting rows and each expanded raw classifier used 123,594. The app now reports exact exclusions and measured learning curves under Training Data. The contaminated Somfy 7-1 evaluation was retired from the dashboard. The verified replacement found fewer false alerts and more misses with the new raw ensemble, so the deployed policy remains the release ensemble. [Full audit and experiments](DATASET_EXPANSION.md)

## Adaptive policy and ML-only verification

The release remains the recommended policy. The new registry, nested calibration comparison, reserve capture results, dataset inventory, and size-specific threshold measurements are published with the paper. The research candidate is selectable in Advanced Settings. Browser checks covered ML-first sessions, explicit Hybrid mode, reset, reports, and model evidence on narrow and desktop views. ML does not reliably detect Slammer, set6 remains unlabeled at flow level, and the measured ensemble still misses both FTP-Patator diagnostic slices. [Adaptive results and limits](ADAPTIVE_ENSEMBLE.md)
