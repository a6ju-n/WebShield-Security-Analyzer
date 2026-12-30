import pandas as pd
import numpy as np
import joblib
import json
import re

from pathlib import Path
from feature_extraction_v2 import extract_features

BASE_DIR = Path(__file__).resolve().parent

V2_DIR = BASE_DIR / "models/v2"
V3_DIR = BASE_DIR / "models/v3"
V31_DIR = BASE_DIR / "models/v31"

# Load models
print("Loading WebShield Hybrid Model V3.1...")

rf_model = joblib.load(
    V2_DIR / "Random_Forest_Default.joblib"
)

tfidf_model = joblib.load(
    V3_DIR / "TFIDF_Default.joblib"
)

vectorizer = joblib.load(
    V3_DIR / "tfidf_vectorizer_v3.joblib"
)

# Load optimized configuration
with open(
    V31_DIR / "hybrid_config.json",
    "r",
    encoding="utf-8"
) as file:

    config = json.load(file)

RF_WEIGHT = config["RF_Weight"]
TFIDF_WEIGHT = config["TFIDF_Weight"]
THRESHOLD = config["Threshold"]

print("RF Weight:", RF_WEIGHT)
print("TF-IDF Weight:", TFIDF_WEIGHT)
print("Threshold:", THRESHOLD)

assert np.isclose(RF_WEIGHT + TFIDF_WEIGHT, 1.0)


# Same normalization used during TF-IDF training
def normalize_url(url):

    url = str(url).strip()

    url = re.sub(
        r"^https?://",
        "",
        url,
        flags=re.IGNORECASE
    )

    url = url.removeprefix("//")

    url = url.split("#", 1)[0]

    if url.count("/") == 1 and url.endswith("/"):
        url = url[:-1]

    return url


# Original diagnostic URLs
urls = [
    "https://www.google.com",
    "https://www.google.com/",
    "https://www.google.com/search?q=python",
    "https://github.com",
    "https://github.com/login",
    "https://github.com/settings/profile",
    "https://www.youtube.com",
    "https://www.youtube.com/feed/subscriptions",
    "https://www.instagram.com",
    "https://www.instagram.com/accounts/login/",
    "https://www.amazon.in",
    "https://www.amazon.in/s?k=laptop",
    "https://www.wikipedia.org",
    "https://en.wikipedia.org/wiki/Python",
    "https://www.microsoft.com",
    "https://www.microsoft.com/en-in/windows/",
    "https://www.python.org",
    "https://www.python.org/downloads/",
    "https://stackoverflow.com/questions",
    "https://chatgpt.com/"
]

# Structural feature extraction
features = [extract_features(url) for url in urls]

assert all(feature is not None for feature in features)

X_rf = pd.DataFrame(features).astype("float32")

X_rf = X_rf[rf_model.feature_names_in_]

# TF-IDF feature extraction
normalized_urls = [
    normalize_url(url) for url in urls
]

X_tfidf = vectorizer.transform(normalized_urls)

# Model predictions
rf_index = list(rf_model.classes_).index(0)

tfidf_index = list(tfidf_model.classes_).index(0)

rf_scores = rf_model.predict_proba(
    X_rf
)[:, rf_index]

tfidf_scores = tfidf_model.predict_proba(
    X_tfidf
)[:, tfidf_index]

# Hybrid prediction
hybrid_scores = (
    RF_WEIGHT * rf_scores
    + TFIDF_WEIGHT * tfidf_scores
)

results = []

correct = 0
incorrect = 0

print("\n===== HYBRID MODEL PREDICTIONS =====")

for url, rf, tfidf, hybrid in zip(
    urls,
    rf_scores,
    tfidf_scores,
    hybrid_scores
):

    prediction = (
        "Phishing"
        if hybrid >= THRESHOLD
        else "Legitimate"
    )

    if prediction == "Legitimate":
        correct += 1
    else:
        incorrect += 1

    print("\nURL:", url)

    print(f"RF Score      : {rf*100:.2f}%")
    print(f"TF-IDF Score  : {tfidf*100:.2f}%")
    print(f"Hybrid Score  : {hybrid*100:.2f}%")

    print("Prediction    :", prediction)

    results.append({
        "URL": url,
        "RF_Score": rf,
        "TFIDF_Score": tfidf,
        "Hybrid_Score": hybrid,
        "Prediction": prediction
    })

# Save results
pd.DataFrame(results).to_csv(
    V31_DIR / "diagnostic_predictions_v31.csv",
    index=False
)

print("\n===== HYBRID TEST SUMMARY =====")

print("Total URLs:", len(urls))
print("Correct predictions:", correct)
print("False positives:", incorrect)

print(
    f"Correct classification rate: "
    f"{correct / len(urls) * 100:.2f}%"
)

print(
    f"False positive rate: "
    f"{incorrect / len(urls) * 100:.2f}%"
)

print("\nTesting completed successfully.")