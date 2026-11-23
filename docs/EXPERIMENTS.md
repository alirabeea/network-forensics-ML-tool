# Planned experiments

Compare Logistic Regression, Random Forest, and Gradient Boosting on binary benign/malicious classification using CIC-IDS2017.

1. Create a reproducible 80/20 training/test split with stratification by class.
2. Use stratified five-fold cross-validation within the training partition. Fit preprocessing separately on each fold's training subset and optimize model selection for malicious-class F1 score.
3. Refit the selected configuration for each model on the full training partition and evaluate it on the held-out test partition.
4. Report F1 score, precision, recall, and false-positive rate. Treat malicious traffic as the positive class and compute false-positive rate as the proportion of benign flows predicted as malicious.

Record split settings, preprocessing decisions, model configurations, and generated metrics under `results/`.
