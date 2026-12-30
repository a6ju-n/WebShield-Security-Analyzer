import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path

# Define paths
BASE_DIR = Path(__file__).resolve().parent
DATASET = BASE_DIR / "datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
GRAPH_DIR = BASE_DIR / "graphs"

GRAPH_DIR.mkdir(exist_ok=True)

# Load dataset
df = pd.read_csv(DATASET)

# Dataset inspection
print("\n===== DATASET SHAPE =====")
print(df.shape)

print("\n===== COLUMN NAMES =====")
print(df.columns.tolist())

print("\n===== DATASET INFORMATION =====")
df.info()

print("\n===== SUMMARY STATISTICS =====")
print(df.describe())

print("\n===== MISSING VALUES =====")
print(df.isnull().sum())

print("\n===== DUPLICATE RECORDS =====")
print(df.duplicated().sum())

print("\n===== DUPLICATE URLs =====")
print(df.duplicated(subset=["URL"]).sum())

print("\n===== CLASS DISTRIBUTION =====")
print(df["label"].value_counts())

print("\n===== CLASS PERCENTAGE =====")
print(df["label"].value_counts(normalize=True) * 100)

# Class distribution graph
sns.set_theme(style="whitegrid")

plt.figure(figsize=(8, 5))

ax = sns.countplot(
    data=df,
    x="label",
    hue="label",
    palette={0: "#EF4444", 1: "#22C55E"},
    legend=False,
    order=[0, 1]
)

plt.title("Phishing vs Legitimate URLs")
plt.xlabel("URL Classification")
plt.ylabel("Number of URLs")
ax.set_xticks([0, 1], ["Phishing", "Legitimate"])

for container in ax.containers:
    ax.bar_label(container)

plt.tight_layout()
plt.savefig(GRAPH_DIR / "class_distribution.png", dpi=300)
plt.show()

# URL length distribution
plt.figure(figsize=(10, 5))

sns.histplot(
    data=df,
    x="URLLength",
    hue="label",
    bins=50,
    kde=True
)

plt.title("URL Length Distribution")
plt.xlabel("URL Length")
plt.ylabel("Frequency")

plt.tight_layout()
plt.savefig(GRAPH_DIR / "url_length.png", dpi=300)
plt.show()

print("\nDataset analysis completed successfully.")