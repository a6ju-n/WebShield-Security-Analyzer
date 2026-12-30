import pandas as pd
from pathlib import Path

# Define paths
BASE_DIR = Path(__file__).resolve().parent

RAW_DATA = (
    BASE_DIR / "datasets/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
)

PROCESSED_DIR = BASE_DIR / "datasets/processed"
PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

# Load required columns
df = pd.read_csv(RAW_DATA, usecols=["URL", "label"])

print("===== ORIGINAL DATASET =====")
print("Total records:", len(df))

# Remove missing values
df = df.dropna(subset=["URL", "label"]).copy()

# Remove surrounding whitespace
df["URL"] = df["URL"].str.strip()

# Remove empty URLs
df = df[df["URL"] != ""].copy()

# Keep valid labels
df = df[df["label"].isin([0, 1])].copy()

# Check duplicate URLs
print("\n===== DUPLICATE URLs =====")
print(df.duplicated(subset=["URL"]).sum())

# Check conflicting labels
conflicts = df.groupby("URL")["label"].nunique()
conflicting_urls = conflicts[conflicts > 1].index

print("\n===== CONFLICTING URLs =====")
print(len(conflicting_urls))

# Remove URLs having conflicting labels
df = df[~df["URL"].isin(conflicting_urls)].copy()

# Remove duplicate URLs
df = df.drop_duplicates(subset=["URL"])

# Reset index
df = df.reset_index(drop=True)

# Final dataset information
print("\n===== CLEANED DATASET =====")
print("Total records:", len(df))

print("\n===== MISSING VALUES =====")
print(df.isnull().sum())

print("\n===== REMAINING DUPLICATES =====")
print(df.duplicated(subset=["URL"]).sum())

print("\n===== CLASS DISTRIBUTION =====")
print(df["label"].value_counts())

print("\n===== CLASS PERCENTAGE =====")
print(df["label"].value_counts(normalize=True) * 100)

# Save cleaned dataset
OUTPUT_FILE = PROCESSED_DIR / "cleaned_urls.csv"

df.to_csv(OUTPUT_FILE, index=False)

print("\nPreprocessing completed successfully.")
print("Saved to:", OUTPUT_FILE)