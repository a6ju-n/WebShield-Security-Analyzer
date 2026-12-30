import pandas as pd
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent

RAW_DIR = BASE_DIR / "datasets/raw"
OUTPUT_DIR = BASE_DIR / "datasets/processed/v2"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

print("Loading datasets...")

# Load PhiUSIIL
phi = pd.read_csv(
    RAW_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv",
    usecols=["URL", "label"]
)

phi["source"] = "PhiUSIIL"

# Load Kaggle
kaggle = pd.read_csv(
    RAW_DIR / "malicious_phish.csv"
)

kaggle = kaggle.dropna(subset=["url", "type"]).copy()

kaggle["url"] = kaggle["url"].str.strip()
kaggle["type"] = kaggle["type"].str.strip().str.lower()

# Remove conflicting original labels
conflicts = kaggle.groupby("url")["type"].nunique()

bad_urls = conflicts[conflicts > 1].index

kaggle = kaggle[~kaggle["url"].isin(bad_urls)]

# Select required categories
kaggle = kaggle[
    kaggle["type"].isin(["benign", "phishing"])
].copy()

kaggle = kaggle.rename(columns={"url": "URL"})

# Standardize labels
kaggle["label"] = kaggle["type"].map({
    "benign": 1,
    "phishing": 0
})

kaggle["source"] = "Kaggle"

kaggle = kaggle[["URL", "label", "source"]]

# Merge datasets
df = pd.concat(
    [phi, kaggle],
    ignore_index=True
)

print("\n===== BEFORE CLEANING =====")
print("Total records:", len(df))

# Basic cleaning
df = df.dropna(subset=["URL", "label"]).copy()

df["URL"] = df["URL"].str.strip()

df = df[df["URL"] != ""]

df = df[df["label"].isin([0, 1])]

df["label"] = df["label"].astype(int)

# Remove exact duplicates within each source
df = df.drop_duplicates(
    subset=["URL", "label", "source"]
)


# Generate URL comparison keys
def normalize_url(url):

    try:
        url = str(url).strip()

        if "://" not in url and not url.startswith("//"):
            url = "//" + url

        parsed = urlsplit(url)

        if parsed.scheme not in ("", "http", "https"):
            return None

        host = parsed.hostname

        if not host:
            return None

        host = host.lower()

        port = parsed.port

        if port is not None:
            host = f"{host}:{port}"

        path = parsed.path

        if path == "/":
            path = ""

        return (host, path, parsed.query)

    except (ValueError, TypeError):
        return None


print("\nNormalizing URL comparison keys...")

df["key"] = df["URL"].apply(normalize_url)

# Remove invalid URLs
print("Invalid URLs:", df["key"].isna().sum())

df = df.dropna(subset=["key"]).copy()

# Check conflicting labels
conflicts = df.groupby("key")["label"].nunique()

conflicting_keys = conflicts[conflicts > 1].index

print("\nConflicting keys:", len(conflicting_keys))

# Save conflicting records separately
conflict_mask = df["key"].isin(conflicting_keys)

df.loc[
    conflict_mask,
    ["URL", "label", "source"]
].to_csv(
    OUTPUT_DIR / "conflicting_urls.csv",
    index=False
)

# Exclude conflicting records
df = df[~conflict_mask].copy()

# Preserve source information for shared records
shared = df.groupby("key")["source"].transform("nunique") > 1

df.loc[shared, "source"] = "Both"

# Select one representative per comparison key
df = df.drop_duplicates(subset=["key"])

# Remove temporary comparison key
df = df.drop(columns=["key"])

# Shuffle dataset
df = df.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

# Final statistics
print("\n===== FINAL V2 DATASET =====")

print("Total records:", len(df))

print("\n===== CLASS DISTRIBUTION =====")
print(df["label"].value_counts())

print("\n===== CLASS PERCENTAGE =====")
print(df["label"].value_counts(normalize=True) * 100)

print("\n===== SOURCE DISTRIBUTION =====")
print(df["source"].value_counts())

print("\n===== SOURCE VS LABEL =====")
print(pd.crosstab(df["source"], df["label"]))

print("\n===== MISSING VALUES =====")
print(df.isnull().sum())

print("\n===== DUPLICATE URLs =====")
print(df.duplicated(subset=["URL"]).sum())

# Save final dataset
OUTPUT_FILE = OUTPUT_DIR / "merged_urls_v2.csv"

df.to_csv(OUTPUT_FILE, index=False)

print("\nDataset integration completed successfully.")
print("Saved to:", OUTPUT_FILE)