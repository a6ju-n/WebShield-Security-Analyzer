import pandas as pd
import numpy as np
import joblib
import time
import gc

from pathlib import Path

from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix
)

# Define paths
BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"
MODEL_DIR = BASE_DIR / "models/v2"

MODEL_DIR.mkdir(parents=True, exist_ok=True)

print("Loading V2 datasets...")

# Load datasets
train = pd.read_csv(DATA_DIR / "train_v2.csv")
validation = pd.read_csv(DATA_DIR / "validation_v2.csv")

# Separate features and labels
X_train = train.drop(columns=["label"]).astype("float32")
y_train = train["label"]

X_val = validation.drop(columns=["label"]).astype("float32")
y_val = validation["label"]

# Verify datasets
assert X_train.shape[1] == 36
assert X_train.columns.equals(X_val.columns)
assert set(y_train.unique()) == {0, 1}
assert set(y_val.unique()) == {0, 1}
assert np.isfinite(X_train.to_numpy()).all()
assert np.isfinite(X_val.to_numpy()).all()

print("Training shape:", X_train.shape)
print("Validation shape:", X_val.shape)

print("\nTraining class distribution:")
print(y_train.value_counts())

print("\nValidation class distribution:")
print(y_val.value_counts())

# Release unused memory
del train, validation
gc.collect()


# Create models
def create_model(algorithm, weight):

    if algorithm == "Logistic_Regression":

        return Pipeline([
            ("scaler", StandardScaler()),

            ("classifier", LogisticRegression(
                max_iter=3000,
                class_weight=weight,
                random_state=42
            ))
        ])

    elif algorithm == "Decision_Tree":

        return DecisionTreeClassifier(
            max_depth=25,
            min_samples_split=10,
            min_samples_leaf=5,
            class_weight=weight,
            random_state=42
        )

    elif algorithm == "Random_Forest":

        return RandomForestClassifier(
            n_estimators=100,
            max_depth=25,
            min_samples_split=5,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight=weight,
            random_state=42,
            n_jobs=4
        )

    raise ValueError("Unknown algorithm")


# Experiment configurations
experiments = [

    ("Logistic_Regression", None),
    ("Logistic_Regression", "balanced"),

    ("Decision_Tree", None),
    ("Decision_Tree", "balanced"),

    ("Random_Forest", None),
    ("Random_Forest", "balanced")

]

results = []

total_start = time.perf_counter()

# Training loop
for number, (algorithm, weight) in enumerate(
    experiments, start=1
):

    weight_name = "Balanced" if weight else "Default"

    model_name = f"{algorithm}_{weight_name}"

    print("\n" + "=" * 60)
    print(f"EXPERIMENT {number}/6")
    print("Model:", model_name)
    print("=" * 60)

    model = create_model(algorithm, weight)

    # Train model
    print("Training started...")

    start = time.perf_counter()

    model.fit(X_train, y_train)

    training_time = time.perf_counter() - start

    # Training predictions
    train_prediction = model.predict(X_train)

    train_accuracy = accuracy_score(
        y_train, train_prediction
    )

    train_f1 = f1_score(
        y_train,
        train_prediction,
        pos_label=0,
        zero_division=0
    )

    # Validation predictions
    start = time.perf_counter()

    prediction = model.predict(X_val)

    prediction_time = time.perf_counter() - start

    # Phishing probability
    phishing_index = list(model.classes_).index(0)

    probability = model.predict_proba(
        X_val
    )[:, phishing_index]

    # Evaluation metrics
    accuracy = accuracy_score(y_val, prediction)

    precision = precision_score(
        y_val,
        prediction,
        pos_label=0,
        zero_division=0
    )

    recall = recall_score(
        y_val,
        prediction,
        pos_label=0,
        zero_division=0
    )

    f1 = f1_score(
        y_val,
        prediction,
        pos_label=0,
        zero_division=0
    )

    binary_labels = (y_val == 0).astype(int)

    roc_auc = roc_auc_score(
        binary_labels,
        probability
    )

    average_precision = average_precision_score(
        binary_labels,
        probability
    )

    # Confusion matrix
    cm = confusion_matrix(
        y_val,
        prediction,
        labels=[1, 0]
    )

    tn, fp, fn, tp = cm.ravel()

    # Error rates
    fpr = fp / (fp + tn)
    fnr = fn / (fn + tp)

    # Overfitting gap
    gap = train_accuracy - accuracy

    # Print results
    print(f"\nTraining Accuracy   : {train_accuracy*100:.4f}%")
    print(f"Validation Accuracy : {accuracy*100:.4f}%")
    print(f"Accuracy Gap        : {gap*100:.4f} pp")

    print(f"\nTraining F1         : {train_f1*100:.4f}%")
    print(f"Validation F1       : {f1*100:.4f}%")

    print(f"Precision           : {precision*100:.4f}%")
    print(f"Recall              : {recall*100:.4f}%")

    print(f"ROC-AUC             : {roc_auc:.6f}")
    print(f"Average Precision   : {average_precision:.6f}")

    print(f"\nFalse Positive Rate : {fpr*100:.4f}%")
    print(f"False Negative Rate : {fnr*100:.4f}%")

    print(f"\nTraining Time       : {training_time:.2f} seconds")
    print(f"Prediction Time     : {prediction_time:.4f} seconds")

    print("\nConfusion Matrix:")
    print(cm)

    print("\nTrue Positive :", tp)
    print("True Negative :", tn)
    print("False Positive:", fp)
    print("False Negative:", fn)

    # Save trained model
    model_path = MODEL_DIR / f"{model_name}.joblib"

    joblib.dump(
        model,
        model_path,
        compress=3
    )

    model_size = model_path.stat().st_size / (1024 * 1024)

    print(f"Model Size: {model_size:.2f} MB")

    # Store results
    results.append({

        "Model": model_name,
        "Training_Accuracy": train_accuracy,
        "Validation_Accuracy": accuracy,
        "Accuracy_Gap": gap,
        "Training_F1": train_f1,
        "Precision": precision,
        "Recall": recall,
        "F1_Score": f1,
        "ROC_AUC": roc_auc,
        "Average_Precision": average_precision,
        "FPR": fpr,
        "FNR": fnr,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "Training_Time": training_time,
        "Prediction_Time": prediction_time,
        "Model_Size_MB": model_size

    })

    # Save progress after each experiment
    pd.DataFrame(results).to_csv(
        MODEL_DIR / "model_comparison_v2.csv",
        index=False
    )

    # Release memory
    del model
    del train_prediction
    del prediction
    del probability

    gc.collect()


# Final comparison
results_df = pd.DataFrame(results)

results_df = results_df.sort_values(
    by="F1_Score",
    ascending=False
)

results_df.to_csv(
    MODEL_DIR / "model_comparison_v2.csv",
    index=False
)

print("\n" + "=" * 80)
print("FINAL MODEL COMPARISON")
print("=" * 80)

print(
    results_df[
        [
            "Model",
            "Validation_Accuracy",
            "Precision",
            "Recall",
            "F1_Score",
            "ROC_AUC",
            "FPR",
            "FNR"
        ]
    ].to_string(index=False)
)

# Select best model by validation F1
best_model_name = results_df.iloc[0]["Model"]

best_model = joblib.load(
    MODEL_DIR / f"{best_model_name}.joblib"
)

joblib.dump(
    best_model,
    MODEL_DIR / "best_model_v2.joblib",
    compress=3
)

# Save feature names
joblib.dump(
    X_train.columns.tolist(),
    MODEL_DIR / "feature_names_v2.joblib"
)

total_time = time.perf_counter() - total_start

print("\n===== TRAINING COMPLETED =====")

print("Best Model:", best_model_name)

print(
    "Best Accuracy:",
    round(results_df.iloc[0]["Validation_Accuracy"] * 100, 4),
    "%"
)

print(
    "Best F1 Score:",
    round(results_df.iloc[0]["F1_Score"] * 100, 4),
    "%"
)

print(
    "Total Training Pipeline Time:",
    round(total_time / 60, 2),
    "minutes"
)

print("\nAll models saved successfully.")