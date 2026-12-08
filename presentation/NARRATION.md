# CS 565 final video report

Ali Rabeea and Mitchell Calapai

Aim for a 5–6 minute recording. Use `CS565-Final-Presentation.pptx` and the genuine browser demonstration in `CS565-Live-Demo.webm`. The browser clip has no team narration. Record the spoken presentation and confirm individual contributions before submission.

| Time | Slide | Talk track |
|---|---|---|
| 0:00–0:20 | 1. Title | “Our project investigates whether machine learning can help analysts review archived network captures. We built a local application that reconstructs and scores connections and returns the packet context needed for verification.” |
| 0:20–0:44 | 2. Investigative questions | “A long packet capture can contain many normal connections. We rank flows so a reviewer can look at endpoints, timing, and traffic patterns first. A model score cannot confirm an incident.” |
| 0:44–1:13 | 3. Original data | “The Canadian Institute for Cybersecurity published CIC-IDS2017 in 2017. We sampled 100,000 original labeled TCP and UDP flows from Wednesday through Friday. Monday and Tuesday were held out as full capture days. This makes Tuesday FTP-Patator a previously unseen attack family in our evaluation.” |
| 1:13–1:50 | 4. Pipeline | “The same extractor runs in the app and CLI. It groups packets by endpoint pair and protocol, calculates time and length statistics, and uses the saved training pipeline. We checked the modeled fields against 6,680 original Monday reference flows and excluded features with known legacy mismatches.” |
| 1:50–2:27 | 5. Model comparison | “We tuned Logistic Regression, Random Forest, and Histogram Gradient Boosting using five candidates and five folds. The grouped holdout had no exact or rounded feature overlap. Grouped validation selected boosting, whose holdout had 98.66% malicious-class F1 and a 0.234% false-positive rate.” |
| 2:27–3:00 | 6. Threshold | “At the selected 0.7542 threshold, false positives on the grouped holdout fell from 79 to 33. Missed attacks rose from 59 to 123. We chose the threshold using training-fold predictions. A lower-FPR profile selected on validation reduced held-out false positives further to 23 and raised missed attacks to 174. The original joint validation target remained infeasible.” |
| 3:00–3:42 | 7. Real PCAP results | “Monday was a benign reference slice. Twenty-one of 6,680 matched flows were flagged incorrectly. Tuesday had 105 benign and 14 FTP-Patator reference flows. The model flagged none of those 119 flows at either threshold, so it missed all fourteen attacks. A later disjoint Tuesday slice reproduced the failure. Boosting missed all 16 paired FTP-Patator attacks in that slice.” |
| 3:42–4:40 | 8. Live demo | “I select the saved grouped boosting model, upload the original Monday packet excerpt, and run analysis. It reads 109,931 records and reconstructs 7,914 flows. I open a highly ranked flow and copy the exact endpoint-and-time filter for Wireshark. Then I export the HTML report and JSON summary.” |
| 4:40–5:15 | 9. Forensic errors | “The highest-scoring benign tabular case had strong directional byte asymmetry. A missed Bot-labeled flow was only two packets long. These patterns help us decide what context to look for. They cannot tell us why the model scored any individual flow.” |
| 5:15–5:45 | 10. Conclusion and presenters | “The tabular results demonstrate strong fit to the benchmark. Raw-capture evaluation revealed why we still need independent evidence and why unseen traffic matters. We recommend using the output to prioritize a manual review. Both team members should now describe the parts they personally contributed.” |

Suggested presentation split. Ali covers slides 1–6, then Mitchell covers slides 7–10. Adjust speaking roles and add each member's verified project contributions before recording.

## Recording and demo procedure

1. Run the acquisition, preparation, training, and evaluation commands in the repository README when the saved run is unavailable.
2. Launch `./scripts/start.sh` and open `http://127.0.0.1:8501`. Keep the release ensemble and Balanced profiles.
3. Upload `data/raw/Monday-bounded.pcapng` and start the selected scan mode. Open **Investigate** and filter by detection method or endpoint.
4. Open **Flow investigation**. Show both endpoints, ports, UTC timing, packet counters, and the Wireshark expression. Keep flagged predictions distinct from the 6,680 paired Monday reference outcomes.
5. Open **Export and reports** and download `report.html` and `summary.json`. The live demo clip shows the actual browser workflow and can be played if the live recording needs a fallback.
6. Return to the presentation for errors, limitations, and team contributions. Confirm audio playback and readability before submitting.

To regenerate the browser capture, install the optional recorder and Chromium, then run it while Streamlit is running.

```bash
python -m pip install playwright
python -m playwright install --only-shell chromium
python scripts/record_demo.py --capture data/raw/Monday-bounded.pcapng \
    --output reports/forensic/runs/final-browser --record
```

The screen recording was made with the actual working app and original capture bytes. The team recording and course submission remain to be done.

## Optional ML follow-up segment

Launch with `./scripts/start.sh`. In **Overview**, select **Random Forest · IoT-23 research** and compare it with the grouped forest. Open **Additional ML evidence** to enable singleton-packet and anomaly scores. Analyze `set6.pcap` with signature detection switched off for the ML comparison, then enable signatures for a separate run. The research forest flagged 15 of 38 flows and the grouped models flagged zero. Set6 has no independently verified per-flow labels. On Slammer, every ML model missed the packet in the initial follow-up. Suricata's result belongs in the signature panel.

In **Model performance**, open **Independent IoT-23 ML replay**. Clarify that all 116,558 matched positives belong to one previously unseen scan recording. The IoT-only forest achieved 100% recall and 2.13% false positives on that paired cohort. A follow-up with 702 matched benign Wednesday CIC examples lowered the false-positive count from 626 to 2 in a fresh Thursday slice of 2,287 benign flows. The Thursday slice cannot establish attack recall. The grouped boosting model remains the broad-use default pending more independent labeled attacks. [Methods and evidence](../docs/RAW_CAPTURE_ML.md)

## Current scanner demonstration

Start with `./scripts/start.sh`. Open **Scan**, upload Slammer, turn on **Check known threat signatures**, and select **Start Comprehensive Scan**. On **Results**, read the ML flag count, signature-only count, and overlap. Open the finding and copy its Wireshark filter. Download the forensic HTML and CSV from **Reports**. Return to **Scan**, switch off **Check known threat signatures**, and scan the same capture. Open the same-capture comparison and explain the unchanged ML outcome. Use **Model Performance** for labeled research results.

For Slammer, report zero ensemble flags, two genuine signature alerts, and one unique flow finding. For set6, report zero ensemble flags and 17 signature-only flows. In the separate untouched Okiru and Somfy study, the ensemble caught all 115,354 paired positives with zero flags among the 55 benign flows. Point out that the attack examples are from one recording and two individual models tied the ensemble. [Ensemble evidence](../docs/ENSEMBLE.md)

## Final optimization follow-up

Open **Model Performance** after the capture demonstration. Show the independent Kenjiro and Somfy evaluation. Read the false-positive card and the confusion matrix together. For both ensembles, 116,040 labeled malicious flows were flagged and 2,981 of 3,039 labeled benign flows were also flagged. The high F1 is specific to a cohort dominated by attacks. Open **Attack Performance** and choose **Capture environment** to compare the two recordings.

In **Hyperparameter Optimization**, select Random Forest, change the X-axis to `n_estimators`, and view the F1 and false-positive tradeoff before opening the heatmap. Explain that blank cells are untested and that fold selection precedes holdout evaluation. Point out that the candidate increased false alerts on CIC Monday and still missed all 30 FTP-Patator flows. The release remains the scan default. If showing candidate scan settings, restore the recommended defaults before the next demonstration.

Describe the Slammer result with the two engines separately. The ML vote did not flag it, and Suricata produced two alerts for one connection. On set6 the candidate added nine ML-only flagged flows. There is no independent per-flow truth for those nine. Open the report downloads and show how an investigator can review those leads alongside the signature evidence.

## Capture generalization correction

On slide 10, compare the 98.73% diagnostic F1 with the 98.09% false-positive rate. Always flagging every flow would yield 98.71% F1. The release's 50.95% balanced accuracy tells us the scanner was barely better than chance at that operating point. Both frozen votes assigned their maximum score to all malicious flows and nearly all benign flows. The earlier Somfy 7-1 comparison used a packet-identical alias with conflicting labels. The verified holdout used different recordings and is shown in the expansion results.

On slide 11, explain that the ML-only replays still missed Slammer and all 30 paired FTP-Patator flows. The ten flags on set6 cannot be scored without per-flow ground truth. Demonstrate the row-normalized matrix, class distributions, and before-and-after comparison. Explain that more representative capture environments are needed to tell recurring benign behavior apart from malicious traffic.


## Dataset expansion demonstration

Open **Model Performance → Training Data**. Show that each of the three expanded CIC models received 1,581,489 fitting rows and the raw flow models received 123,594 each. Select balanced accuracy on the learning curve and explain that the test cohort and threshold stayed fixed as the fit size changed. In Files and exclusions, explain the conflicting Somfy 7-1 label provenance.

On the verified holdout the expanded raw vote lowered false alerts from 33 to 19, and missed 61 attacks versus one for the release. On Gafgyt the candidate missed all 41 labeled malicious flows. The ordinary scanner uses the release. The viewer can open the natural, vector-overlap-removed and balanced cohorts as distinct evaluations.

## Adaptive ensemble and current scan default

Start the capture demo with **Start ML-Only Scan**. Both policies leave Slammer unflagged. Enable **Check known threat signatures** and run the capture again to show signature evidence as a separate result. Restore the defaults before leaving the workspace. On set6, show the disagreement link and how the maximum release vote stayed below the ensemble cutoff. Explain that set6 lacks independent per-flow labels.

On the new reserved evaluation slide, compare TP 57,685, FP 1 and FN 1 for the release with TP 57,681, FP 0 and FN 5 for the selected adaptive candidate. Explain that both missed the single C&C-Mirai flow, and that the candidate missed four extra port-scan flows. The deployment gate preserved the previous release. Open **Model Performance → Adaptive Ensemble** and select the historical cohort to show Gafgyt counts of 41, 0, and 40 for the release, adaptive candidate, and capture-balanced HGB.

In **Training Data**, show the frozen versus recalibrated curves. Threshold fitting raised the full-size fit from 78.16% to 87.43% balanced accuracy on the same CIC holdout. End with the lack of independent malicious UDP coverage and the continuing FTP-Patator misses. The team still needs to record and submit its narrated report.

## Course template and screenshot sequence

For the final narrated submission, use the professor’s required titles and order with the exhibits in the [screenshot guide](screenshots/README.md). It provides an 8–9 minute sequence and identifies two results to discuss. Verify the exact approved wording before filling the Goals slide. Keep the final recording under ten minutes. The repository’s research deck and silent browser recording are reference materials.
