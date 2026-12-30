import pandas as pd
import numpy as np
import joblib

from pathlib import Path
from sklearn.metrics import (
    roc_curve,
    roc_auc_score,
    average_precision_score
)

BASE_DIR = Path(__file__).resolve().parent

V2_DIR = BASE_DIR / "models/v2"
V3_DIR = BASE_DIR / "models/v3"
OUTPUT_DIR = BASE_DIR / "models/v31"

DATA_DIR = BASE_DIR / "datasets/processed/v2"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

print("===== WEBSHIELD V3.1 HYBRID MODEL =====")

# Load partition assignments
assignments = pd.read_csv(
    DATA_DIR / "split_assignments_v2.csv"
)

validation = assignments[
    assignments["split"] == "validation"
].reset_index(drop=True)

# Load structural features
features = pd.read_csv(
    DATA_DIR / "features_v2.csv"
)

# Align structural features with TF-IDF prediction order
features = features.set_index("source_index")

assert features.index.is_unique

val_features = features.loc[
    validation["source_index"]
].reset_index(drop=True)

# Verify label alignment
assert np.array_equal(
    val_features["label"].to_numpy(),
    validation["label"].to_numpy()
)

# Phishing = positive class
y = (
    validation["label"].to_numpy() == 0
).astype(int)

# Load Random Forest
print("\nLoading Random Forest...")

rf_model = joblib.load(
    V2_DIR / "Random_Forest_Default.joblib"
)

X_rf = val_features[
    rf_model.feature_names_in_
].astype("float32")

phishing_index = list(rf_model.classes_).index(0)

rf_scores = rf_model.predict_proba(
    X_rf
)[:, phishing_index]

# Load saved TF-IDF validation scores
print("Loading TF-IDF scores...")

tfidf_scores = np.load(
    V3_DIR / "TFIDF_Default_scores.npy"
)

# Verify prediction alignment
assert len(rf_scores) == len(tfidf_scores) == len(y)

assert np.isfinite(rf_scores).all()
assert np.isfinite(tfidf_scores).all()

print("Validation records:", len(y))

# Verify against previous results
rf_auc = roc_auc_score(y, rf_scores)

tfidf_auc = roc_auc_score(y, tfidf_scores)

print(f"Random Forest ROC-AUC: {rf_auc:.6f}")
print(f"TF-IDF ROC-AUC: {tfidf_auc:.6f}")

assert np.isclose(rf_auc, 0.896345, atol=0.00001)
assert np.isclose(tfidf_auc, 0.915963, atol=0.00001)

print("Baseline verification passed.")

positive_count = int(y.sum())
negative_count = len(y) - positive_count

results = []

# Evaluate weights from 0% to 100%
for rf_weight in np.linspace(0, 1, 21):

    tfidf_weight = 1 - rf_weight

    hybrid_scores = (
        rf_weight * rf_scores
        + tfidf_weight * tfidf_scores
    )

    # Calculate evaluation metrics
    auc = roc_auc_score(y, hybrid_scores)

    ap = average_precision_score(y, hybrid_scores)

    fpr, recall, thresholds = roc_curve(
        y,
        hybrid_scores,
        drop_intermediate=False
    )

    tp = np.rint(recall * positive_count).astype(int)
    fp = np.rint(fpr * negative_count).astype(int)

    fn = positive_count - tp
    tn = negative_count - fp

    precision = np.divide(
        tp,
        tp + fp,
        out=np.zeros(len(tp), dtype=float),
        where=(tp + fp) != 0
    )

    f1 = np.divide(
        2 * precision * recall,
        precision + recall,
        out=np.zeros(len(tp), dtype=float),
        where=(precision + recall) != 0
    )

    accuracy = (tp + tn) / len(y)

    table = pd.DataFrame({
        "Threshold": thresholds,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "FPR": fpr,
        "FNR": 1 - recall,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn
    })

    table = table[
        np.isfinite(table["Threshold"])
    ]

    strategies = {
        "Maximum F1": table,

        "FPR 1%": table[
            table["FPR"] <= 0.01
        ],

        "FPR 5%": table[
            table["FPR"] <= 0.05
        ],

        "FPR 10%": table[
            table["FPR"] <= 0.10
        ]
    }

    for strategy, candidates in strategies.items():

        if candidates.empty:
            continue

        if strategy == "Maximum F1":

            best = candidates.sort_values(
                ["F1", "FPR"],
                ascending=[False, True]
            ).iloc[0]

        else:

            best = candidates.sort_values(
                ["Recall", "FPR"],
                ascending=[False, True]
            ).iloc[0]

        results.append({
            "RF_Weight": rf_weight,
            "TFIDF_Weight": tfidf_weight,
            "Strategy": strategy,
            "ROC_AUC": auc,
            "Average_Precision": ap,
            **best.to_dict()
        })

    print(
        f"RF: {rf_weight*100:.0f}% | "
        f"TF-IDF: {tfidf_weight*100:.0f}% | "
        f"ROC-AUC: {auc:.6f}"
    )


# Save all experiment results
results_df = pd.DataFrame(results)

results_df.to_csv(
    OUTPUT_DIR / "hybrid_comparison_v31.csv",
    index=False
)

print("\n===== BEST CONFIGURATIONS =====")

best_results = []

for strategy in [
    "Maximum F1",
    "FPR 1%",
    "FPR 5%",
    "FPR 10%"
]:

    subset = results_df[
        results_df["Strategy"] == strategy
    ]

    if subset.empty:
        continue

    metric = (
        "F1"
        if strategy == "Maximum F1"
        else "Recall"
    )

    best = subset.sort_values(
        [metric, "FPR"],
        ascending=[False, True]
    ).iloc[0]

    best_results.append(best.to_dict())

    print("\n" + "=" * 50)
    print(strategy)
    print("=" * 50)

    print(f"RF Weight    : {best['RF_Weight']*100:.0f}%")
    print(f"TF-IDF Weight: {best['TFIDF_Weight']*100:.0f}%")

    print(f"Threshold    : {best['Threshold']:.6f}")
    print(f"Accuracy     : {best['Accuracy']*100:.4f}%")
    print(f"Precision    : {best['Precision']*100:.4f}%")
    print(f"Recall       : {best['Recall']*100:.4f}%")
    print(f"F1 Score     : {best['F1']*100:.4f}%")

    print(f"ROC-AUC      : {best['ROC_AUC']:.6f}")
    print(f"FPR          : {best['FPR']*100:.4f}%")
    print(f"FNR          : {best['FNR']*100:.4f}%")

    print(f"False Positives: {int(best['FP'])}")
    print(f"False Negatives: {int(best['FN'])}")


# Save best configurations
best_df = pd.DataFrame(best_results)

best_df.to_csv(
    OUTPUT_DIR / "best_hybrid_configurations.csv",
    index=False
)

# Save provisional configuration under 5% FPR
selected = best_df[
    best_df["Strategy"] == "FPR 5%"
]

if not selected.empty:

    selected.iloc[0].to_json(
        OUTPUT_DIR / "hybrid_config.json",
        indent=4,
        double_precision=15
    )

print("\n===== HYBRID EVALUATION COMPLETED =====")
print("Total configurations evaluated:", len(results_df))