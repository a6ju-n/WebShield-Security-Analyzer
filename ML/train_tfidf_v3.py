import pandas as pd
import numpy as np
import joblib
import time
import gc
import re

from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    roc_curve
)

# Define paths
BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"
MODEL_DIR = BASE_DIR / "models/v3"

MODEL_DIR.mkdir(parents=True, exist_ok=True)

print("===== WEBSHIELD V3 TF-IDF TRAINING =====")

# Load original URLs and partition assignments
urls = pd.read_csv(
    DATA_DIR / "merged_urls_v2.csv",
    usecols=["URL", "label"]
)

assignments = pd.read_csv(
    DATA_DIR / "split_assignments_v2.csv"
)

# Verify partition assignments
assert assignments["source_index"].is_unique

assert set(assignments["split"]) == {
    "train", "validation", "test"
}


def normalize_url(url):

    url = str(url).strip()

    # Remove scheme
    url = re.sub(
        r"^https?://",
        "",
        url,
        flags=re.IGNORECASE
    )

    url = url.removeprefix("//")

    # Remove fragment
    url = url.split("#", 1)[0]

    # Normalize root slash
    if url.count("/") == 1 and url.endswith("/"):
        url = url[:-1]

    return url


def load_partition(name):

    partition = assignments[
        assignments["split"] == name
    ]

    indices = partition["source_index"].to_numpy()

    data = urls.iloc[indices].reset_index(drop=True)

    assert np.array_equal(
        data["label"].to_numpy(),
        partition["label"].to_numpy()
    )

    X = data["URL"].map(normalize_url)
    y = data["label"].to_numpy()

    return X, y


print("\nLoading training and validation URLs...")

X_train, y_train = load_partition("train")
X_val, y_val = load_partition("validation")

print("Training records:", len(X_train))
print("Validation records:", len(X_val))

# Release unused memory
del urls, assignments
gc.collect()

# Learn vocabulary using training data only
print("\nBuilding character vocabulary...")

sample = X_train.sample(
    n=min(50000, len(X_train)),
    random_state=42
)

vocabulary_builder = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    max_features=50000,
    min_df=5,
    dtype=np.float32,
    lowercase=True,
    sublinear_tf=True
)

start = time.perf_counter()

vocabulary_builder.fit(sample)

vocabulary = vocabulary_builder.vocabulary_

print("Vocabulary size:", len(vocabulary))

del vocabulary_builder, sample
gc.collect()

# Build TF-IDF using fixed vocabulary
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    vocabulary=vocabulary,
    dtype=np.float32,
    lowercase=True,
    sublinear_tf=True
)

print("\nGenerating training TF-IDF matrix...")

X_train_tfidf = vectorizer.fit_transform(X_train)

print("Training matrix shape:", X_train_tfidf.shape)

print("\nGenerating validation TF-IDF matrix...")

X_val_tfidf = vectorizer.transform(X_val)

print("Validation matrix shape:", X_val_tfidf.shape)

vectorization_time = time.perf_counter() - start

print(
    f"Vectorization time: {vectorization_time:.2f} seconds"
)

# Save vectorizer
joblib.dump(
    vectorizer,
    MODEL_DIR / "tfidf_vectorizer_v3.joblib",
    compress=3
)

del X_train, X_val, vocabulary
gc.collect()

# Define experiments
experiments = {
    "TFIDF_Default": None,
    "TFIDF_Balanced": "balanced"
}

results = []

for model_name, weight in experiments.items():

    print("\n" + "=" * 60)
    print("Training:", model_name)
    print("=" * 60)

    model = SGDClassifier(
        loss="log_loss",
        penalty="l2",
        alpha=0.000001,
        max_iter=1000,
        tol=1e-4,
        class_weight=weight,
        random_state=42,
        average=True
    )

    start = time.perf_counter()

    model.fit(X_train_tfidf, y_train)

    training_time = time.perf_counter() - start

    # Training performance
    train_pred = model.predict(X_train_tfidf)

    train_accuracy = accuracy_score(
        y_train,
        train_pred
    )

    train_f1 = f1_score(
        y_train,
        train_pred,
        pos_label=0,
        zero_division=0
    )

    # Validation performance
    start = time.perf_counter()

    prediction = model.predict(X_val_tfidf)

    prediction_time = time.perf_counter() - start

    phishing_index = list(model.classes_).index(0)

    scores = model.predict_proba(
        X_val_tfidf
    )[:, phishing_index]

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
        scores
    )

    avg_precision = average_precision_score(
        binary_labels,
        scores
    )

    cm = confusion_matrix(
        y_val,
        prediction,
        labels=[1, 0]
    )

    tn, fp, fn, tp = cm.ravel()

    fpr = fp / (fp + tn)
    fnr = fn / (fn + tp)

    gap = train_accuracy - accuracy

    # Recall under the same 5% FPR constraint
    fprs, recalls, thresholds = roc_curve(
        binary_labels,
        scores,
        drop_intermediate=False
    )

    eligible = np.where(
        (fprs <= 0.05) & np.isfinite(thresholds)
    )[0]

    if len(eligible):

        best_index = eligible[
            np.argmax(recalls[eligible])
        ]

        recall_at_5 = recalls[best_index]
        threshold_at_5 = thresholds[best_index]

    else:
        recall_at_5 = np.nan
        threshold_at_5 = np.nan

    # Print results
    print(f"\nTraining Accuracy   : {train_accuracy*100:.4f}%")
    print(f"Validation Accuracy : {accuracy*100:.4f}%")
    print(f"Accuracy Gap        : {gap*100:.4f} pp")

    print(f"\nTraining F1         : {train_f1*100:.4f}%")
    print(f"Validation F1       : {f1*100:.4f}%")

    print(f"Precision           : {precision*100:.4f}%")
    print(f"Recall              : {recall*100:.4f}%")

    print(f"ROC-AUC             : {roc_auc:.6f}")
    print(f"Average Precision   : {avg_precision:.6f}")

    print(f"\nFalse Positive Rate : {fpr*100:.4f}%")
    print(f"False Negative Rate : {fnr*100:.4f}%")

    print(f"\nRecall at 5% FPR    : {recall_at_5*100:.4f}%")
    print(f"Threshold at 5% FPR : {threshold_at_5:.6f}")

    print(f"\nTraining Time       : {training_time:.2f}s")
    print(f"Prediction Time     : {prediction_time:.4f}s")

    print("\nConfusion Matrix:")
    print(cm)

    print("\nTrue Positive :", tp)
    print("True Negative :", tn)
    print("False Positive:", fp)
    print("False Negative:", fn)

    # Save model
    model_path = MODEL_DIR / f"{model_name}.joblib"

    joblib.dump(
        model,
        model_path,
        compress=3
    )

    # Save validation scores for hybrid experiments
    np.save(
        MODEL_DIR / f"{model_name}_scores.npy",
        scores
    )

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
        "Average_Precision": avg_precision,
        "FPR": fpr,
        "FNR": fnr,
        "Recall_at_5_FPR": recall_at_5,
        "Threshold_at_5_FPR": threshold_at_5,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "Training_Time": training_time,
        "Prediction_Time": prediction_time
    })

    del model, train_pred, prediction, scores
    gc.collect()


# Final comparison
results_df = pd.DataFrame(results)

results_df.to_csv(
    MODEL_DIR / "tfidf_comparison_v3.csv",
    index=False
)

print("\n===== FINAL V3 COMPARISON =====")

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
            "Recall_at_5_FPR"
        ]
    ].to_string(index=False)
)

print("\nV3 TF-IDF training completed successfully.")