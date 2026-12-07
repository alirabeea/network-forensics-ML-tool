"""Rank unusual flow features against a fitted benign training reference."""

import numpy as np
from sklearn.ensemble import IsolationForest


class BenignIsolationForest(IsolationForest):
    def fit(self, features, y=None, sample_weight=None):
        super().fit(features, sample_weight=sample_weight)
        self.benign_scores_ = np.sort(-super().score_samples(features))
        return self

    def score_samples(self, features):
        raw = -super().score_samples(features)
        return np.searchsorted(self.benign_scores_, raw, side="right") / (len(self.benign_scores_) + 1)
