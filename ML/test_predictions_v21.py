import pandas as pd
import joblib

from pathlib import Path
from feature_extraction_v21 import extract_features

BASE_DIR = Path(__file__).resolve().parent

MODEL_DIR = BASE_DIR / "models/v21"

models = {
    "Random Forest Default":
        "Random_Forest_Default.joblib",

    "Random Forest Balanced":
        "Random_Forest_Balanced.joblib"
}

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

features = [extract_features(url) for url in urls]

assert all(feature is not None for feature in features)

X = pd.DataFrame(features).astype("float32")

results = pd.DataFrame({"URL": urls})

for name, filename in models.items():

    model = joblib.load(MODEL_DIR / filename)

    X_model = X[model.feature_names_in_]

    predictions = model.predict(X_model)

    phishing_index = list(model.classes_).index(0)

    probabilities = model.predict_proba(
        X_model
    )[:, phishing_index]

    correct = int((predictions == 1).sum())
    incorrect = int((predictions == 0).sum())

    print("\n" + "=" * 60)
    print(name)
    print("=" * 60)

    for url, prediction, probability in zip(
        urls, predictions, probabilities
    ):

        status = (
            "Legitimate"
            if prediction == 1
            else "Phishing"
        )

        print("\nURL:", url)
        print("Prediction:", status)
        print(f"Phishing score: {probability * 100:.2f}%")

    print("\n===== TEST SUMMARY =====")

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

    results[name] = predictions
    results[name + "_Score"] = probabilities

results.to_csv(
    MODEL_DIR / "diagnostic_predictions_v21.csv",
    index=False
)

print("\nTesting completed successfully.")