# Network Forensics workspace

Run `./scripts/setup.sh` from the repository root, then `./scripts/start.sh`. Open the URL printed by startup. The default address is `http://127.0.0.1:8501`. Set `STREAMLIT_SERVER_PORT=8502` on the launch command if the default port is taken. Press Ctrl+C in the terminal to stop the server.

## Scan

Drop a PCAP or PCAPNG into **Packet capture** or use the upload button. Review the selected filename, size, format, and validation status. Use **Remove capture** to clear it, or use the upload picker to replace it. File selection checks the capture header and size. The packet records are processed when you start a scan.

- **Hybrid** runs the release ML ensemble and local Suricata rules when the signature engine is ready. Choose **Start Comprehensive Scan**.
- **ML-only** runs the same ensemble with signature analysis disabled. Turn off **Check known threat signatures** and choose **Start ML-Only Scan**. The signature engine also falls back when its configuration is unavailable.

**Advanced Settings** contains the release and research ensemble choices, supporting models, manual operating points, signature paths, limits, and diagnostics. **Restore Recommended Defaults** resets the draft configuration. Draft settings apply when you run another scan. A successful scan freezes its engine status, capture identity, settings, and counts for results and reports.

## Review and investigate

**Results** shows coverage, ML flags, combined flagged flows, and unmatched findings where applicable. The flagged share uses assessed flows as its denominator. Unmatched packet findings are separate from the unique flow count. If consecutive scans use the same capture and ML configuration in opposite modes, open the comparison panel. It records each scan's counts and leaves the current export tied to the current scan.

Open a finding or go to **Investigate**. Filter by endpoint, protocol, rule, reference, or detection method and select a record. Copy the endpoint or Wireshark filter with the code block's copy action. Review the observed packet and flow statistics alongside model decisions, anomaly rank, and any corroborating signature evidence. Export a selected finding as CSV.

## Research and exports

**Model Performance** uses labeled evaluation artifacts. Use **Evaluation Details** to select the cohort, primary model, comparison models, and profile. The overview shows the evaluation protocol, coverage, core metrics, and confusion counts. The section selector opens detailed comparisons, confusion matrices, detection curves, attack performance, optimization, training and generalization, efficiency and explainability, and dataset analysis.

**Hyperparameter Optimization** supports model and protocol selection, X–Y scatter plots, measured heatmap cells, controlled numeric sweeps when comparable trials exist, validation tradeoffs, training evidence, search history, parallel coordinates, and trial tables. The selected trial describes validation. The deployed ensemble is shown separately in the objective and policy details.

**Reports** has collections for the current capture, evaluation, optimization, and research figures. The forensic HTML includes mode and engine outcome. The CSV and JSON retain the evidence and counts for that scan. Research downloads are available before a capture scan.

## Coverage and recovery

The tool processes local files and focuses on supported TCP/UDP flows. Check the packet and ML coverage when a scan has no findings. A scan without flags still requires an assessment of coverage. Anomaly rank measures unusual behavior relative to a reference. A Suricata execution failure leaves available ML evidence and is marked as a failure. Unlabeled uploads provide no accuracy or recall measurement. Results persist within the browser session, and downloads provide a durable copy.
