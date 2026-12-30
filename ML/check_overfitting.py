import pandas as pd
import joblib

from pathlib import Path
from sklearn.metrics import accuracy_score, f1_score

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed"
MODEL_DIR = BASE_DIR / "models"

train = pd.read_csv(DATA_DIR / "train.csv")
validation = pd.read_csv(DATA_DIR / "validation.csv")

X_train = train.drop(columns=["label"])
y_train = train["label"]

X_val = validation.drop(columns=["label"])
y_val = validation["label"]

models = [
    "Logistic_Regression",
    "Decision_Tree",
    "Random_Forest"
]

for name in models:

    model = joblib.load(MODEL_DIR / f"{name}.joblib")

    train_pred = model.predict(X_train)
    val_pred = model.predict(X_val)

    train_acc = accuracy_score(y_train, train_pred)
    val_acc = accuracy_score(y_val, val_pred)

    train_f1 = f1_score(y_train, train_pred, pos_label=0)
    val_f1 = f1_score(y_val, val_pred, pos_label=0)

    gap = train_acc - val_acc

    print("\n================================")
    print("Model:", name)
    print("================================")

    print(f"Training Accuracy   : {train_acc * 100:.4f}%")
    print(f"Validation Accuracy : {val_acc * 100:.4f}%")
    print(f"Accuracy Gap        : {gap * 100:.4f} pp")

    print(f"Training F1         : {train_f1:.4f}")
    print(f"Validation F1       : {val_f1:.4f}")


# Random Forest feature importance

model = joblib.load(MODEL_DIR / "Random_Forest.joblib")

importance = pd.DataFrame({
    "Feature": X_train.columns,
    "Importance": model.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print("\n===== FEATURE IMPORTANCE =====")
print(importance.to_string(index=False))

importance.to_csv(
    MODEL_DIR / "feature_importance.csv",
    index=False
)

# Check potential dataset bias

print("\n===== HTTPS DISTRIBUTION =====")

print(pd.crosstab(
    train["label"],
    train["IsHTTPS"],
    normalize="index"
) * 100)

print("\n===== PATH LENGTH DISTRIBUTION =====")

print(train.groupby("label")["PathLength"].describe())

print("\n===== URL LENGTH DISTRIBUTION =====")

print(train.groupby("label")["URLLength"].describe())
