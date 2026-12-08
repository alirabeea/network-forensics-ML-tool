# CS 565 Gradescope milestone coverage

Ali Rabeea and Mitchell Calapai · UMass Amherst CS 565 Computer Security

The README gives exact commands with data and artifact paths. Both captures are original CIC-IDS2017 packet bytes in bounded PCAPNG files. The separate mid-project demonstration is the CLI `demo` command and its report. The final presentation adds the browser workflow, scientific comparisons, error analysis, and the investigation artifacts.

## Mid-project · November 30, 2026 at 11:59 PM EST

| Approved goal | Implementation | Verification | Observed status |
|---|---|---|---|
| Complete PCAP-to-classifier pipeline | `extraction/flows.py`, `inference/analysis.py` | `cs565-forensics demo`; `CS565_REAL_TESTS=1 python -m pytest -q` | Classified flows from original Tuesday bytes through to export. |
| Accept raw PCAP input | `extraction/capture.py`, `app/main.py` | Classic PCAP and PCAPNG tests; genuine Monday and Tuesday browser uploads | Both binary formats supported. Both original PCAPNG files uploaded and analyzed. |
| Extract bidirectional network flows | `extraction/flows.py` | `verify-schema`; genuine integration tests | Monday reconstructed 7,914 flows from 109,931 records. Tuesday reconstructed 454 from 93,971. |
| Preprocess and extract model-compatible features | `extraction/schema.py`, `preprocessing/schema.py`, `evaluation/compatibility.py` | `cs565-forensics verify-schema` | The 21-feature gate passed on 6,680 original Monday reference pairs and 119 Tuesday pairs. |
| Feed features to a trained classifier | `models/artifacts.py`, `inference/analysis.py` | `cs565-forensics analyze`; browser demo | The selected saved grouped boosting pipeline loaded and produced scores on both captures. |
| Output actual classification results | `inference/analysis.py`, `forensics/report.py` | `cs565-forensics demo`; inspect both CSVs and `summary.json` | Tuesday produced 427 benign predictions and 27 suspicious predictions for forensic review. |
| Optimize malicious-class F1 | `evaluation/metrics.py`, `models/training.py` | `cs565-forensics train`; `grouped/hist_gradient_boosting_metrics.json` | Grouped validation selected boosting with 97.53% OOF F1 at threshold 0.754194. |
| Tune model hyperparameters | `models/training.py` | Six `*_search.csv` files in the standard and grouped run folders | Three classifiers, five randomized candidates and five training folds per candidate in both protocols. |

## Final · December 9, 2026 at 11:59 PM EST

| Approved goal | Implementation or deliverable | Verification | Observed status |
|---|---|---|---|
| Support other compatible PCAP files | `extraction/capture.py`, `tests/integration/test_workflow.py` | Genuine Monday and Tuesday integration tests; classic PCAP tests | Both original capture days exercised. Tuesday produced identical flows after recontainerizing the genuine packets as classic PCAP. |
| Build a functional interface | `app/main.py`, `scripts/record_demo.py` | Browser workflow on both original excerpts | Upload, extraction, ranking, inspection, Wireshark filter, and browser downloads verified. |
| Minimize false-positive rates | `evaluation/metrics.py`, `evaluation/pcap.py` | Default and selected confusion counts | Grouped holdout false positives fell from 79 to 33. Monday paired false positives fell from 30 to 21. The 1% FPR and 95% recall constraint was infeasible in grouped validation. |
| Evaluate performance and generalization | `evaluation/reporting.py`, `evaluation/pcap.py` | `cs565-forensics evaluate`; both `evaluate-pcap` runs | Standard/grouped comparisons, confusion counts, PR/ROC, timing, and validation importance generated. Tuesday missed all 14 paired unseen FTP-Patator flows. |
| Produce the research paper | `reports/paper/PAPER.md`, `reports/paper/CS565-Research-Paper.pdf` | `python scripts/render_paper.py` | Nine pages, with genuine experiments, error cases, and measured limitations. |
| Prepare and record the final video report | `presentation/CS565-Final-Presentation.pptx`, `presentation/NARRATION.md`, `presentation/CS565-Live-Demo.webm` | Replay the actual browser recording and follow the narration guide | Recorded demonstration and presentation package available. The team still needs to record narration, confirm individual contributions, and submit the final video. |

## December follow-up acceptance

| Goal | Change and evidence | Status and boundary |
|---|---|---|
| Other PCAP files | Both formats passed on two independently sourced Wireshark files and three CIC-IDS2017 excerpts. IPv6 options, malformed records, and protocol rejection have automated coverage. See `reports/paper/CAPTURE_FOLLOWUP.json`. | Complete for documented formats and tested encapsulations. Unlabeled external traces verify parsing and inference. |
| UI | Redesigned workspace with real progress, model selection and comparison, recent analysis isolation, interactive charting, filter and inspection workflows, and exports. See `presentation/assets/` and `scripts/record_demo.py`. | Complete for the tested local workflows. |
| Minimize false positives | Validation-only policies, grouped holdout tradeoff, calibration diagnostics, and independent raw-slice check. Boosting had 23 FP and 174 FN at the lower-FPR policy, compared with 33 FP and 123 FN at its deployed default. | Evaluation complete. The joint validation target remains infeasible for the deployed grouped boosting model on this cohort. |
| Evaluate model accuracy | Standard and grouped studies reproduced from archived scores, with class support, confusion counts, uncertainty, and an additional labeled paired capture slice. | Complete as a measured study. Broader generalization remains limited. Boosting missed all 14 original and 16 later paired FTP-Patator flows. |

## Raw-capture ML follow-up

| Goal | New evidence | Remaining limitation |
| --- | --- | --- |
| Classify different PCAPs | Seven flow models, singleton packet scores and anomaly ranks exercised on genuine captures. Original and enriched features were extracted in one pass. | New models missed Slammer by ML. The scan cohort cannot establish worm or broad malware detection. |
| Functional UI | Model comparisons, optional packet and anomaly evidence, explicit hybrid counts and exported scores were exercised in Chromium. | Additional scores are investigative leads and require independent interpretation. |
| Reduce false positives | The mixed forest reduced false positives from 626 to 2 among 2,287 held-out benign Thursday flows compared with the IoT-only forest. | The original grouped model gave zero on this cohort. The mixed forest still exceeded 1% FPR on the previously evaluated IoT cohort. |
| Evaluate ML performance and generalization | Five capture-group folds, a stratified 80/20 experiment, independent IoT replay and paired CIC reference captures measured real scores and tradeoffs. | The independent IoT positives were all from one scan recording. Thursday added independent benign verification. |

[Methods, capture counts, scores and reproducibility](RAW_CAPTURE_ML.md)

## Unified scanner follow-up

| Goal | Evidence |
| --- | --- |
| Upload and investigate | Scan, Results, Investigate, and Reports use a unified verified capture result. |
| Classify varied captures | The frozen ensemble was replayed on new Okiru and Somfy scenarios and the original CIC excerpts. |
| Control false positives | Weighted voting achieved 1.15% development FPR at 99.97% recall. The 1% joint target was infeasible. |
| Evaluate held-out ML | The new Okiru cohort showed full recall with 55 matched benign flows. Both named malicious diagnostic captures still had zero ML flags. |

[Reproducibility and limitations](ENSEMBLE.md)

### Final optimization follow-up

| Goal | Observed verification | Status |
| --- | --- | --- |
| Work with other PCAPs | Real HTTP, DNS, harmless UDP, PCAPNG redirects and the 120,000-record Okiru replay completed. | Verified for the documented formats and limits. |
| User interface | Model Performance now reads versioned metrics and trial artifacts without retraining. | Implemented. |
| Minimize false-positive rates | Candidate grouped FPR was 3.50%. Independent FPR was 98.09% for both ensembles, and candidate Monday FPR rose from 0.73% to 3.76%. | Unresolved across environments. |
| Evaluate model accuracy | Same-cohort comparison, five-fold searches, independent labels, and capture-level results are archived. | Verified as measured research, with significant generalization limitations. |
| Record final video | Updated slides and narration are available. | Final team recording and submission remain open. |

[Final experiment and reproduction details](FINAL_OPTIMIZATION.md)

## Adaptive follow-up

The scanner launches in ML-only mode and shows component disagreement in Results and Investigate. An additional reserved evaluation and controlled threshold study extend the accuracy and false-alarm evidence. The adaptive candidate stayed research-only, and the Slammer and FTP-Patator ML misses remain unresolved. The human-presented submission video remains a team deliverable. [Exact results](ADAPTIVE_ENSEMBLE.md)
