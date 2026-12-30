import pandas as pd
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent

DATASET = BASE_DIR / "datasets/raw/malicious_phish.csv"

# Load dataset
df = pd.read_csv(DATASET)

print("===== DATASET SHAPE =====")
print(df.shape)

print("\n===== COLUMN NAMES =====")
print(df.columns.tolist())

print("\n===== MISSING VALUES =====")
print(df.isnull().sum())

print("\n===== CLASS DISTRIBUTION =====")
print(df["type"].value_counts())

print("\n===== DUPLICATE URLs =====")
print(df.duplicated(subset=["url"]).sum())

# Remove missing values
df = df.dropna(subset=["url", "type"]).copy()

df["url"] = df["url"].str.strip()
df["type"] = df["type"].str.strip().str.lower()

df = df[df["url"] != ""]

# Identify conflicting labels
conflicts = df.groupby("url")["type"].nunique()
conflicting_urls = conflicts[conflicts > 1].index

print("\n===== CONFLICTING URLs =====")
print(len(conflicting_urls))

# Remove conflicting URLs
df = df[~df["url"].isin(conflicting_urls)]

# Select required categories
df = df[df["type"].isin(["benign", "phishing"])].copy()

df = df.drop_duplicates(subset=["url"])

print("\n===== FILTERED DATASET =====")
print(df.shape)

print(df["type"].value_counts())


def parse_url(url):
    try:
        if "://" not in url:
            url = "//" + url

        return urlsplit(url)

    except ValueError:
        return None


# Extract URL components
parsed = df["url"].apply(parse_url)

df["URLLength"] = df["url"].str.len()

df["Scheme"] = parsed.apply(
    lambda x: (x.scheme or "missing") if x else "invalid"
)

df["PathLength"] = parsed.apply(
    lambda x: len(x.path) if x else None
)

df["QueryLength"] = parsed.apply(
    lambda x: len(x.query) if x else None
)

df["Domain"] = parsed.apply(
    lambda x: x.hostname if x else None
)

# Analyse both categories separately
for category in ["benign", "phishing"]:

    data = df[df["type"] == category]

    print("\n" + "=" * 50)
    print("CATEGORY:", category.upper())
    print("=" * 50)

    print("\nTotal URLs:", len(data))

    print("Unique hostnames:",
          data["Domain"].nunique())

    print("\n===== SCHEME DISTRIBUTION =====")
    print(data["Scheme"].value_counts())

    print("\n===== SCHEME PERCENTAGE =====")
    print(
        data["Scheme"].value_counts(normalize=True) * 100
    )

    print("\n===== URL LENGTH =====")
    print(data["URLLength"].describe())

    print("\n===== PATH LENGTH =====")
    print(data["PathLength"].describe())

    print("\n===== QUERY LENGTH =====")
    print(data["QueryLength"].describe())

    print("\n===== URL LENGTH GROUPS =====")

    print("1-30 characters:",
          data["URLLength"].between(1, 30).sum())

    print("31-56 characters:",
          data["URLLength"].between(31, 56).sum())

    print("57-82 characters:",
          data["URLLength"].between(57, 82).sum())

    print("83-150 characters:",
          data["URLLength"].between(83, 150).sum())

    print("Above 150 characters:",
          (data["URLLength"] > 150).sum())

    print("\n===== URL STRUCTURE =====")

    print("URLs without paths:",
          (data["PathLength"] == 0).sum())

    print("URLs with paths:",
          (data["PathLength"] > 0).sum())

    print("Short paths (1-20):",
          data["PathLength"].between(1, 20).sum())

    print("Medium paths (21-50):",
          data["PathLength"].between(21, 50).sum())

    print("Long paths (above 50):",
          (data["PathLength"] > 50).sum())

    print("URLs with query parameters:",
          (data["QueryLength"] > 0).sum())

    print("Invalid hostnames:",
          data["Domain"].isna().sum())

    print("\n===== TOP 10 HOSTNAMES =====")
    print(data["Domain"].value_counts().head(10))

print("\nDataset analysis completed successfully.")