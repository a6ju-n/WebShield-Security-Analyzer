"""Frozen preprocessing and inference for the historical WebShield models."""
from functools import lru_cache
from pathlib import Path
import json
import re

import joblib
import numpy as np
import pandas as pd

from .feature_extraction_v2 import extract_features as features_v2
from .feature_extraction_v21 import extract_features as features_v21

ROOT = Path(__file__).resolve().parent / "models"
MODEL_NAMES = (
    "v2_rf_default", "v2_rf_balanced", "v21_rf_default", "v21_rf_balanced",
    "v3_tfidf_default", "v3_tfidf_balanced", "v31_hybrid",
)
FILES = {
    "v2_rf_default": "v2/Random_Forest_Default.joblib",
    "v2_rf_balanced": "v2/Random_Forest_Balanced.joblib",
    "v21_rf_default": "v21/Random_Forest_Default.joblib",
    "v21_rf_balanced": "v21/Random_Forest_Balanced.joblib",
    "v3_tfidf_default": "v3/TFIDF_Default.joblib",
    "v3_tfidf_balanced": "v3/TFIDF_Balanced.joblib",
}


def normalize_tfidf(url):
    """Exactly matches the V3 training normalization."""
    url = re.sub(r"^https?://", "", str(url).strip(), flags=re.IGNORECASE)
    url = url.removeprefix("//").split("#", 1)[0]
    if url.count("/") == 1 and url.endswith("/"):
        url = url[:-1]
    return url


@lru_cache(maxsize=None)
def load_artifact(relative):
    # Only fixed paths to trusted local artifacts are used.
    return joblib.load(ROOT / relative)


@lru_cache(maxsize=1)
def hybrid_config():
    cfg = json.loads((ROOT / "v31/hybrid_config.json").read_text(encoding="utf-8"))
    if not np.isclose(cfg["RF_Weight"] + cfg["TFIDF_Weight"], 1):
        raise ValueError("Invalid hybrid weights")
    if not 0 <= cfg["Threshold"] <= 1:
        raise ValueError("Invalid hybrid threshold")
    return cfg


def thresholds():
    return {name: hybrid_config()["Threshold"] if name == "v31_hybrid" else .5
            for name in MODEL_NAMES}


def score_urls(urls, names=MODEL_NAMES):
    """Return phishing-class scores (class 0), with no network or training."""
    urls = list(urls)
    names = tuple(names)
    if not set(names).issubset(MODEL_NAMES):
        raise ValueError("Unknown model name")
    required = set(names)
    if "v31_hybrid" in required:
        required.update(("v2_rf_default", "v3_tfidf_default"))
    frames = {}
    scores = {}
    for name in MODEL_NAMES[:-1]:
        if name not in required:
            continue
        model = load_artifact(FILES[name])
        if set(model.classes_) != {0, 1}:
            raise ValueError("Unexpected model class mapping")
        if "_rf_" in name:
            version = name.split("_")[0]
            if version not in frames:
                extractor = features_v2 if version == "v2" else features_v21
                rows = [extractor(url) for url in urls]
                if any(row is None for row in rows):
                    raise ValueError("Invalid URL in prediction batch")
                frames[version] = pd.DataFrame(rows).astype("float32")
            frame = frames[version]
            columns = list(model.feature_names_in_)
            if set(frame.columns) != set(columns) or len(columns) != 36:
                raise ValueError("Structural feature schema mismatch")
            X = frame[columns]
        else:
            if "tfidf" not in frames:
                vectorizer = load_artifact("v3/tfidf_vectorizer_v3.joblib")
                frames["tfidf"] = vectorizer.transform([normalize_tfidf(u) for u in urls])
            X = frames["tfidf"]
        scores[name] = model.predict_proba(X)[:, list(model.classes_).index(0)]
    if "v31_hybrid" in names:
        cfg = hybrid_config()
        scores["v31_hybrid"] = (cfg["RF_Weight"] * scores["v2_rf_default"]
                                 + cfg["TFIDF_Weight"] * scores["v3_tfidf_default"])
    return {name: scores[name] for name in names}
