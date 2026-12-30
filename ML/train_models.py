import pandas as pd
import joblib
import time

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
    confusion_matrix
)

# Define paths
BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed"
MODEL_DIR = BASE_DIR / "models"

MODEL_DIR.mkdir(parents=True, exist_ok=True)

# Load training and validation datasets
train = pd.read_csv(DATA_DIR / "train.csv")
validation = pd.read_csv(DATA_DIR / "validation.csv")

# Separate features and labels
X_train = train.drop(columns=["label"])
y_train = train["label"]

X_val = validation.drop(columns=["label"])
y_val = validation["label"]

print("Training shape:", X_train.shape)
print("Validation shape:", X_val.shape)

# Define models
models = {

    "Logistic_Regression": Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            max_iter=2000,
            random_state=42
        ))
    ]),

    "Decision_Tree": DecisionTreeClassifier(
        max_depth=20,
        min_samples_leaf=5,
        random_state=42
    ),

    "Random_Forest": RandomForestClassifier(
        n_estimators=100,
        max_depth=25,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    )
}

results = []

# Train each model
for name, model in models.items():

    print("\n" + "=" * 50)
    print("Training:", name)
    print("=" * 50)

    start_time = time.perf_counter()

    model.fit(X_train, y_train)

    training_time = time.perf_counter() - start_time

    # Predictions
    start_time = time.perf_counter()

    predictions = model.predict(X_val)

    prediction_time = time.perf_counter() - start_time

    # Probability of phishing
    phishing_index = list(model.classes_).index(0)

    probabilities = model.predict_proba(
        X_val
    )[:, phishing_index]

    # Performance metrics
    accuracy = accuracy_score(y_val, predictions)

    precision = precision_score(
        y_val, predictions,
        pos_label=0,
        zero_division=0
    )

    recall = recall_score(
        y_val, predictions,
        pos_label=0,
        zero_division=0
    )

    f1 = f1_score(
        y_val, predictions,
        pos_label=0,
        zero_division=0
    )

    auc = roc_auc_score(
        (y_val == 0).astype(int),
        probabilities
    )

    cm = confusion_matrix(
        y_val,
        predictions,
        labels=[1, 0]
    )

    tn, fp, fn, tp = cm.ravel()

    print(f"Accuracy       : {accuracy * 100:.2f}%")
    print(f"Precision      : {precision * 100:.2f}%")
    print(f"Recall         : {recall * 100:.2f}%")
    print(f"F1 Score       : {f1 * 100:.2f}%")
    print(f"ROC-AUC        : {auc:.4f}")
    print(f"Training Time  : {training_time:.2f} seconds")
    print(f"Prediction Time: {prediction_time:.4f} seconds")

    print("\nConfusion Matrix:")
    print(cm)

    print("\nTrue Positive :", tp)
    print("True Negative :", tn)
    print("False Positive:", fp)
    print("False Negative:", fn)

    # Save trained model
    joblib.dump(
        model,
        MODEL_DIR / f"{name}.joblib"
    )

    # Store results
    results.append({
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1_Score": f1,
        "ROC_AUC": auc,
        "Training_Time": training_time,
        "Prediction_Time": prediction_time,
        "False_Positive": fp,
        "False_Negative": fn
    })

# Compare models
results_df = pd.DataFrame(results)

results_df = results_df.sort_values(
    by="F1_Score",
    ascending=False
)

# Save comparison results
results_df.to_csv(
    MODEL_DIR / "model_comparison.csv",
    index=False
)

print("\n===== MODEL COMPARISON =====")

print(results_df.to_string(index=False))

# Select best validation model
best_model_name = results_df.iloc[0]["Model"]

joblib.dump(
    models[best_model_name],
    MODEL_DIR / "best_model.joblib"
)

print("\nBest Model:", best_model_name)

print("\nAll models trained and saved successfully.")