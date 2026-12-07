"""Project already-extracted records into the trained model's exact schema."""

import numpy as np
import pandas as pd

from network_forensics.extraction.schema import FEATURE_SCHEMAS
from network_forensics.preprocessing.schema import project_features


def model_features(frame, schema):
    if schema == "legacy":
        return project_features(frame)
    features = frame.loc[:, list(FEATURE_SCHEMAS[schema])].apply(pd.to_numeric, errors="coerce")
    return features.where(np.isfinite(features) & features.ge(0))
