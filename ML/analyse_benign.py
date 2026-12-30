import pandas as pd
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent

DATASET = BASE_DIR / "datasets/raw/Benign_list_big_final.csv"

# Load dataset
df = pd.read_csv(
    DATASET,
    header=None,
    names=["URL"],
    dtype=str,
    encoding="utf-8-sig"
)

print("===== DATASET SHAPE =====")
print(df.shape)

print("\n===== MISSING VALUES =====")
print(df.isnull().sum())

print("\n===== DUPLICATE URLs =====")
print(df.duplicated(subset=["URL"]).sum())

# Remove missing and duplicate URLs
df = df.dropna(subset=["URL"]).copy()
df["URL"] = df["URL"].str.strip()
df = df[df["URL"] != ""]
df = df.drop_duplicates(subset=["URL"])


def parse_url(url):
    try:
        if "://" not in url:
            url = "http://" + url

        return urlsplit(url)

    except ValueError:
        return None


# Parse URLs without visiting websites
parsed = df["URL"].apply(parse_url)

df["URLLength"] = df["URL"].str.len()

df["HasScheme"] = df["URL"].str.contains(
    r"^https?://",
    case=False,
    regex=True
)

df["IsHTTPS"] = parsed.apply(
    lambda x: int(x.scheme == "https") if x else None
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

print("\n===== CLEANED DATASET =====")
print("Total URLs:", len(df))
print("Unique hostnames:", df["Domain"].nunique())

print("\n===== HTTPS DISTRIBUTION =====")
print(df["IsHTTPS"].value_counts())

print("\n===== HTTPS PERCENTAGE =====")
print(df["IsHTTPS"].value_counts(normalize=True) * 100)

print("\n===== URLs WITHOUT SCHEME =====")
print((~df["HasScheme"]).sum())

print("\n===== URL LENGTH =====")
print(df["URLLength"].describe())

print("\n===== PATH LENGTH =====")
print(df["PathLength"].describe())

print("\n===== QUERY LENGTH =====")
print(df["QueryLength"].describe())

print("\n===== URL STRUCTURE =====")

print("URLs with paths:",
      (df["PathLength"] > 0).sum())

print("URLs without paths:",
      (df["PathLength"] == 0).sum())

print("URLs with query parameters:",
      (df["QueryLength"] > 0).sum())

print("URLs longer than 56 characters:",
      (df["URLLength"] > 56).sum())

print("Invalid or missing hostnames:",
      df["Domain"].isna().sum())

print("\n===== TOP 10 HOSTNAMES =====")
print(df["Domain"].value_counts().head(10))

print("\nAnalysis completed successfully.")