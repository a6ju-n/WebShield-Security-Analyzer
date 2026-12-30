import pandas as pd
import numpy as np
import joblib
import gc

from pathlib import Path
from sklearn.metrics import roc_curve

BASE_DIR = Path(__file__).resolve().parent

OUTPUT_DIR = BASE_DIR / "models/v22"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

experiments = [
    ("v2", "Random_Forest_Default"),
    ("v2", "Random_Forest_Balanced"),
    ("v21", "Random_Forest_Default"),
    ("v21", "Random_Forest_Balanced")
]

results = []

for version, model_name in experiments:

    print("\n" + "=" * 65)
    print("Version:", version)
    print("Model:", model_name)
    print("=" * 65)

    model_path = (
        BASE_DIR / "models" / version /
        f"{model_name}.joblib"
    )

    data_path = (
        BASE_DIR / "datasets/processed" /
        version / f"validation_{version}.csv"
    )

    model = joblib.load(model_path)

    df = pd.read_csv(data_path)

    X = df.drop(columns=["label"]).astype("float32")

    X = X[model.feature_names_in_]

    # Convert phishing into positive class
    y = (df["label"] == 0).astype(int)

    phishing_index = list(model.classes_).index(0)

    scores = model.predict_proba(
        X
    )[:, phishing_index]

    # Calculate all available thresholds
    fpr, tpr, thresholds = roc_curve(
        y,
        scores,
        drop_intermediate=False
    )

    positives = int(y.sum())
    negatives = len(y) - positives

    tp = np.rint(tpr * positives).astype(int)
    fp = np.rint(fpr * negatives).astype(int)

    fn = positives - tp
    tn = negatives - fp

    precision = np.divide(
        tp,
        tp + fp,
        out=np.zeros(len(tp), dtype=float),
        where=(tp + fp) != 0
    )

    recall = tpr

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
    ].copy()

    # Save threshold analysis
    table.to_csv(
        OUTPUT_DIR / f"{version}_{model_name}_thresholds.csv",
        index=False
    )

    # Evaluate multiple selection strategies
    strategies = {
        "Maximum F1": table,

        "Maximum Recall at 1% FPR":
            table[table["FPR"] <= 0.01],

        "Maximum Recall at 5% FPR":
            table[table["FPR"] <= 0.05],

        "Maximum Recall at 10% FPR":
            table[table["FPR"] <= 0.10]
    }

    for strategy, candidates in strategies.items():

        if candidates.empty:
            print(f"\n{strategy}: No eligible threshold")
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

        print(f"\n----- {strategy} -----")

        print(f"Threshold : {best['Threshold']:.6f}")
        print(f"Accuracy  : {best['Accuracy']*100:.2f}%")
        print(f"Precision : {best['Precision']*100:.2f}%")
        print(f"Recall    : {best['Recall']*100:.2f}%")
        print(f"F1 Score  : {best['F1']*100:.2f}%")
        print(f"FPR       : {best['FPR']*100:.2f}%")
        print(f"FNR       : {best['FNR']*100:.2f}%")

        results.append({
            "Version": version,
            "Model": model_name,
            "Strategy": strategy,
            **best.to_dict()
        })

    del model, df, X, table
    gc.collect()


# Save final comparison
comparison = pd.DataFrame(results)

comparison.to_csv(
    OUTPUT_DIR / "threshold_comparison.csv",
    index=False
)

print("\n===== FINAL THRESHOLD COMPARISON =====")

print(
    comparison[
        [
            "Version",
            "Model",
            "Strategy",
            "Threshold",
            "Precision",
            "Recall",
            "F1",
            "FPR"
        ]
    ].to_string(index=False)
)

print("\nThreshold optimization completed.")