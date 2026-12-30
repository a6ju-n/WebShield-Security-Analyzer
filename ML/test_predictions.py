import pandas as pd
import joblib

from pathlib import Path
from feature_extraction import extract_features

BASE_DIR = Path(__file__).resolve().parent

model = joblib.load(
    BASE_DIR / "models/best_model.joblib"
)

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

correct = 0
incorrect = 0

for url in urls:

    features = extract_features(url)

    if features is None:
        continue

    X = pd.DataFrame([features])

    X = X[model.feature_names_in_]

    prediction = model.predict(X)[0]

    probabilities = model.predict_proba(X)[0]

    phishing_index = list(model.classes_).index(0)

    phishing_score = probabilities[phishing_index] * 100

    result = "Legitimate" if prediction == 1 else "Phishing"

    if prediction == 1:
        correct += 1
    else:
        incorrect += 1

    print("\nURL:", url)
    print("Prediction:", result)
    print(f"Phishing score: {phishing_score:.2f}%")

print("\n===== TEST SUMMARY =====")

total = correct + incorrect

print("Total tested:", total)
print("Correct predictions:", correct)
print("False positives:", incorrect)

if total:
    print(f"False positive rate: {incorrect / total * 100:.2f}%")