# Dataset

CIC-IDS2017 provides packet captures and labeled flow CSVs generated with CICFlowMeter. The Canadian Institute for Cybersecurity at the University of New Brunswick collected benign and attack traffic from July 3 to July 7, 2017. [Official dataset description](https://www.unb.ca/cic/datasets/ids-2017.html)

The planned experiments use the labeled flow CSVs. Map benign rows to the benign class and documented attack labels to the malicious class. Inspect the labels, feature schema, duplicate records, and missing or non-finite values before preparing the training and test partitions. Record the feature schema so the PCAP pipeline can produce compatible inputs.

Keep original files in `data/raw/` and derived datasets in `data/processed/`. Use `data/samples/` for small shareable fixtures.
