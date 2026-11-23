# Held-out experiment summary

The positive class is malicious. Metrics use the validation-selected thresholds.

| Protocol | Selected model | OOF F1 | Test F1 | Recall | False-positive rate |
|---|---|---:|---:|---:|---:|
| standard | Random Forest | 0.9739 | 0.9785 | 0.9799 | 0.0096 |
| grouped | Histogram Gradient Boosting | 0.9753 | 0.9866 | 0.9791 | 0.0023 |
