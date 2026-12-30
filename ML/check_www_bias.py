import pandas as pd
import joblib

from pathlib import Path
from urllib.parse import urlsplit
from feature_extraction_v2 import extract_features

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"
MODEL_DIR = BASE_DIR / "models/v2"

# Load dataset
urls = pd.read_csv(DATA_DIR / "merged_urls_v2.csv")

assignments = pd.read_csv(
    DATA_DIR / "split_assignments_v2.csv"
)

# Analyse training data only
train_indices = assignments.loc[
    assignments["split"] == "train",
    "source_index"
]

df = urls.iloc[train_indices.to_numpy()].copy()

print("Training records:", len(df))


def analyse_structure(url):

    try:
        if "://" not in url and not url.startswith("//"):
            url = "//" + url

        parsed = urlsplit(url)

        host = parsed.hostname or ""

        has_www = host.lower().startswith("www.")

        has_path = parsed.path not in ("", "/")

        return has_www, has_path

    except ValueError:
        return None, None


print("\nAnalysing URL structures...")

structure = df["URL"].apply(analyse_structure)

df["HasWWW"] = structure.str[0]
df["HasPath"] = structure.str[1]

print("\n===== WWW DISTRIBUTION =====")

print(pd.crosstab(
    df["label"],
    df["HasWWW"]
))

print("\n===== WWW PERCENTAGE =====")

print(pd.crosstab(
    df["label"],
    df["HasWWW"],
    normalize="index"
) * 100)

print("\n===== WWW AND PATH COMBINATION =====")

print(pd.crosstab(
    [df["HasWWW"], df["HasPath"]],
    df["label"]
))

print("\n===== CLASS PERCENTAGE BY STRUCTURE =====")

print(pd.crosstab(
    [df["HasWWW"], df["HasPath"]],
    df["label"],
    normalize="index"
) * 100)

print("\n===== DATASET SOURCE ANALYSIS =====")

print(pd.crosstab(
    [df["source"], df["label"]],
    [df["HasWWW"], df["HasPath"]]
))

# Load Random Forest Default
model = joblib.load(
    MODEL_DIR / "Random_Forest_Default.joblib"
)

# Feature importance
importance = pd.DataFrame({
    "Feature": model.feature_names_in_,
    "Importance": model.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print("\n===== FEATURE IMPORTANCE =====")

print(importance.to_string(index=False))

importance.to_csv(
    MODEL_DIR / "feature_importance_v2.csv",
    index=False
)

# Controlled prediction comparison
test_urls = [
    "https://www.google.com/search?q=python",
    "https://www.youtube.com/feed/subscriptions",
    "https://www.instagram.com/accounts/login/",
    "https://www.amazon.in/s?k=laptop",
    "https://www.microsoft.com/en-in/windows/",
    "https://www.python.org/downloads/"
]

print("\n===== WWW PREDICTION COMPARISON =====")

phishing_index = list(model.classes_).index(0)

for url in test_urls:

    modified_url = url.replace(
        "https://www.",
        "https://",
        1
    )

    original = extract_features(url)
    modified = extract_features(modified_url)

    X = pd.DataFrame(
        [original, modified]
    ).astype("float32")

    X = X[model.feature_names_in_]

    scores = model.predict_proba(X)[:, phishing_index]

    print("\nURL:", url)

    print(f"With WWW    : {scores[0] * 100:.2f}%")
    print(f"Without WWW : {scores[1] * 100:.2f}%")

    print(
        f"Difference  : "
        f"{(scores[0] - scores[1]) * 100:.2f} pp"
    )

print("\nAnalysis completed successfully.")