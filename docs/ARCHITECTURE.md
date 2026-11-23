# Planned architecture

PCAP upload → flow extraction → feature preprocessing → machine-learning classification → forensic analysis dashboard → export.

| Stage | Planned responsibility |
| --- | --- |
| Upload | The Streamlit app accepts a packet capture for analysis. |
| Flow extraction | `network_forensics.extraction` converts packets into flows and derives model features. |
| Preprocessing | `network_forensics.preprocessing` aligns incoming features with the training schema and applies transformations fitted on training data. |
| Classification | `network_forensics.inference` applies a trained model to classify each flow as benign or malicious. |
| Forensic analysis and export | `network_forensics.forensics` prepares flow summaries for inspection in the dashboard and export for reporting. |

`network_forensics.data` will handle dataset loading. The `models` and `evaluation` packages will cover training and model comparison. The current Streamlit entry point displays project status.
