# System architecture

The CLI and Streamlit call the same analysis service. The service opens a seekable local upload, checks byte limits and hashes it, reconstructs bidirectional TCP and UDP flows, projects the features to a versioned allowlist, and runs a saved preprocessing/classifier pipeline. For comparison, the service extracts and projects the capture once. Each requested model runs against the same ordered feature table and stores its own scores and classifications. The service returns a shared flow table, per-model decisions, timings, and capture/run summaries. The forensic layer generates a Wireshark endpoint/time filter and CSV, JSON, and HTML exports.

| Component | Runtime behavior |
|---|---|
| `extraction/capture.py` | Reads classic PCAP microsecond or nanosecond records and PCAPNG sections, per-interface timestamp options, and timestamped packet blocks. Checks lengths before parsing. |
| `extraction/flows.py` | Uses dpkt for IP/transport decoding. Supports Ethernet and VLAN tags, raw IP, loopback, and Linux cooked capture. Tracks flows by unordered endpoint pair and protocol. Common IPv6 options receive bounds-checked traversal. Unsupported traffic is counted by reason and supported packets by transport. |
| `extraction/schema.py` | Defines the fixed 21-feature order, schema checksum, 120-second legacy timeout, and extractor version. |
| `preprocessing/schema.py` | Resolves column aliases, rejects missing/conflicting features, coerces numeric fields, and keeps identifiers outside predictive inputs. |
| `models/` | Fits fold-local preprocessing, tunes classifiers, selects thresholds, and saves a trusted local model with a JSON sidecar. |
| `evaluation/` | Implements raw/reference alignment, valid binary metrics, held-out evaluation reports, and figures. |
| `inference/analysis.py` | Checks the model bundle, generates predictions, and records run metadata. |
| `forensics/report.py` | Escapes HTML, preserves capture and model hashes, and includes evidence pointers and downloadable artifacts. |

## Flow semantics

Forward follows the first observed packet. A segment expires after a later packet exceeds 120 seconds from its start and an immediately resumed tuple inherits direction. Legacy TCP closes on the first FIN after the opening packet. A FIN can therefore produce a short follow-up segment. No flow depends on header flag *counts* for its prediction. Directional lengths follow legacy transport lengths and can include six bytes of Ethernet minimum-frame padding. The table also records true transport payload bytes separately. Timing uses UTC microseconds. Zero-duration rates are missing and imputed inside the fitted pipeline. Empty directional statistics are zero. Sample standard deviation uses the n−1 denominator with zero for fewer than two observations.

Global packet counters identify records skipped because they could not be decoded, were snaplen-truncated, or used unsupported protocols or link types. Large captures fail explicitly at configured limits. A structurally broken capture stops processing. Packet content is discarded after header and length calculation. Uploads never execute captured bytes and no raw payload is included in findings.

The 21 fields are duration, forward/backward packet counts, directional lengths (sum, extrema, mean, and sample standard deviation), traffic rates, flow interarrival statistics, and directional interarrival totals. Investigative metadata additionally includes active/idle means, header lengths, TCP flags, and aggregate packet-length statistics. Excluded research columns have legacy counting or rounding differences, weak parity evidence, or identifier leakage risk.

## Analyst workspace

Streamlit keeps the active scan in the browser session. A successful attempt atomically replaces the previous result for Results, Investigate and Reports. Selection, draft settings, and the active result have separate session state. A failed attempt leaves the previous completed result accessible and displays an error on Scan. A scan revision isolates page selection and finding widgets between uploads. The inference service keeps no raw packet payload after extraction.

The supplied operating-point thresholds are available in the app only when the evaluated artifact hash matches the loaded model. Benchmark plots use precomputed aggregate evidence and stay separate from unlabeled capture predictions.

## Trust boundary

Model files come from a configured local directory. The loader checks artifact, preprocessing, and extractor versions, feature order, scikit-learn release, fitted class orientation, and SHA-256. A checksum detects changes to the model file relative to its sidecar. The source of each Joblib bundle must be trusted independently. The application binds to loopback by default.

## Offline signature engine

Setup derives an alert-only YAML from the packaged Suricata template and provisions a local ET Open rules bundle with Suricata's official updater. It atomically selects the new bundle after validation. At startup, explicit settings take precedence over the saved valid bundle and platform discovery. The startup checks take place offline.

The signature engine consumes the same capture in a private temporary directory and loads a verified rules snapshot. The application correlates EVE alerts with a unique bidirectional endpoint tuple, timestamp and packet span when present. Exports preserve EVE evidence and distinguish unavailable or failed scans from complete scans. Combined counts use the union of ML flags and uniquely correlated signature findings, with separate unmatched evidence. Suricata checksum diagnostics remain reviewable in the alert evidence and do not increase combined findings.

## Additional ML schemas

The model sidecar fixes the feature order, schema hash, threshold and score type. A versioned raw-capture path adds payload summaries, header and TCP flag statistics, and causal aggregates derived from prior flows within the uploaded capture. It produces the same 21 original features for the existing models on that pass. Payload summaries retain only aggregate counts and entropy. Connection identifiers remain forensic metadata.

The optional singleton classifier emits a packet score only when a flow consists of one supported packet. Isolation Forest fits benign examples and reports ranks relative to the training reference. The capture CSV, JSON summary and HTML report carry these results as optional evidence. The primary flow classifiers determine ML comparison votes and combined flags.

## Unified scan

Scan navigation consists of **Scan**, **Results**, **Investigate**, **Model Performance** and **Reports**, with global access to Settings. Recommended mode loads the checksum-pinned JSON ensemble policy and uses the same packet pass for all applicable ML features. A separate Suricata scan supplies signature evidence only for a requested and validated hybrid scan. The ML-only branch skips engine execution. Engine outcome is frozen with the completed result and drives report sections and combined counts. A low-cost comparison snapshot is retained for consecutive opposite-mode scans of the same capture with equivalent ML settings. The forensic layer correlates and deduplicates both streams and exposes component abstentions, per-flow source, separate unmatched-packet findings, and denominator coverage consistently across UI and exports. Manual combinations and benchmarking are secondary views. [Policy and validation](ENSEMBLE.md)

## Model Performance

The dashboard reads versioned `FINAL_EVALUATION.json` and `FINAL_TRIALS.json` through the evaluation loader. It checks cohort orientation and counts, coverage, trial identities, selected ranks and policy provenance. A mismatched local model directory retains historical results with a visible warning. Streamlit caches by file revision and renders only the selected dashboard section. Saved precision–recall and ROC coordinates derive from labeled predictions. The trial views render measured scatter points and leave unobserved heatmap cells blank.

The optimized policy specifies digest-pinned aliases, component voting thresholds and validation profiles. Scan can explicitly load that research policy without replacing the release policy. The singleton and anomaly models provide supporting scores and abstain outside their scope. Signature output remains independent. [Optimization methods and outcomes](FINAL_OPTIMIZATION.md)

## Frontend decision

Streamlit remains the local frontend. Native widgets provide file upload, focus and keyboard behavior, sidebar collapse, charts, and downloads. The application shell and page modules use shared layout and CSS tokens. Keeping UI and inference in one process preserves the existing service entry points, cached model bundles, and per-session analysis state, and avoids another server or JavaScript build. Browser checks target the pinned Streamlit release because selector names and responsive widget behavior can change across versions.

The progress panel is driven by extractor and scanner stage callbacks. Its percentage is the fraction of input bytes read. The remaining stages use indeterminate status. Reports are generated from the scan snapshot, and labeled performance and optimization views read persisted artifacts independently of the active capture.

## Dataset expansion

The research ingestion path validates original CSV columns and labels in chunks, caches per-file Parquet shards, and persists audited source, holdout and fitting counts. A separate offline extractor streams closed legacy flows to Parquet and stores timeout directions in SQLite. Training Data reads frozen versioned evidence and does not fit models during application startup. [Dataset expansion](DATASET_EXPANSION.md)

## Versioned ensemble registry and engine selection

Historical schema-1 policies use fixed component aliases. Schema 2 maps stable component IDs to model bundles, hashes, schemas, thresholds, and decision or supporting roles. The loader rejects duplicate payloads, incompatible feature schemas, invalid calibration, and overlapping routing scopes. Models project features from one extraction and the fusion service abstains when a decision component has no score for a flow. The policy supports hard voting, calibrated soft voting, fixed logistic stacking, and routes based on protocol and packet count. Model disagreement is shown as investigation evidence alongside the actual ensemble decision.

Fresh Streamlit sessions start with the signature engine disabled. Reset returns to the same mode. Suricata paths are resolved only on explicit opt-in. Results and exports carry their own scan mode and signature status. A subsequent ML-only scan processes no signature alerts from an earlier capture. [Policy evaluation](ADAPTIVE_ENSEMBLE.md)
