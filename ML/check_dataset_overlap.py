import pandas as pd
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "datasets/raw"

print("Loading datasets...")

# PhiUSIIL
phi = pd.read_csv(
    RAW_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv",
    usecols=["URL", "label"]
)

# ISCX
iscx = pd.read_csv(
    RAW_DIR / "Benign_list_big_final.csv",
    header=None,
    names=["URL"],
    encoding="utf-8-sig"
)

iscx["label"] = 1

# Kaggle
kaggle = pd.read_csv(
    RAW_DIR / "malicious_phish.csv"
)

kaggle = kaggle.dropna(subset=["url", "type"]).copy()

kaggle["url"] = kaggle["url"].str.strip()
kaggle["type"] = kaggle["type"].str.strip().str.lower()

# Remove conflicting Kaggle labels
conflicts = kaggle.groupby("url")["type"].nunique()
bad_urls = conflicts[conflicts > 1].index

kaggle = kaggle[~kaggle["url"].isin(bad_urls)]

kaggle = kaggle[
    kaggle["type"].isin(["benign", "phishing"])
].copy()

kaggle = kaggle.rename(columns={"url": "URL"})

kaggle["label"] = kaggle["type"].map({
    "benign": 1,
    "phishing": 0
})

kaggle = kaggle[["URL", "label"]]


# Create comparison keys
def normalize_url(url):

    try:
        url = str(url).strip()

        if not url:
            return None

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
            host += f":{port}"

        path = parsed.path

        if path == "/":
            path = ""

        return (host, path, parsed.query)

    except (ValueError, TypeError):
        return None


def prepare_dataset(df, name):

    df = df.dropna(subset=["URL", "label"]).copy()

    df["URL"] = df["URL"].str.strip()

    df = df[df["URL"] != ""]

    df = df.drop_duplicates(subset=["URL", "label"])

    df["key"] = df["URL"].apply(normalize_url)

    print(f"\n===== {name} =====")

    print("Total records:", len(df))
    print("Invalid URLs:", df["key"].isna().sum())

    df = df.dropna(subset=["key"])

    print("Unique comparison keys:", df["key"].nunique())

    return df


phi = prepare_dataset(phi, "PhiUSIIL")
iscx = prepare_dataset(iscx, "ISCX")
kaggle = prepare_dataset(kaggle, "Kaggle")


# Compare datasets
def compare_datasets(df1, df2, name1, name2):

    exact = set(df1["URL"]) & set(df2["URL"])

    keys1 = set(df1["key"])
    keys2 = set(df2["key"])

    common = keys1 & keys2

    benign1 = set(df1.loc[df1["label"] == 1, "key"])
    phishing1 = set(df1.loc[df1["label"] == 0, "key"])

    benign2 = set(df2.loc[df2["label"] == 1, "key"])
    phishing2 = set(df2.loc[df2["label"] == 0, "key"])

    conflicting = (
        (benign1 & phishing2) |
        (phishing1 & benign2)
    )

    print("\n" + "=" * 50)
    print(f"{name1} vs {name2}")
    print("=" * 50)

    print("Exact URL overlap:", len(exact))

    print("Normalized overlap:", len(common))

    print("Potential label conflicts:", len(conflicting))

    if keys1:
        print(
            f"{name1} overlap percentage:",
            round(len(common) / len(keys1) * 100, 2),
            "%"
        )

    if keys2:
        print(
            f"{name2} overlap percentage:",
            round(len(common) / len(keys2) * 100, 2),
            "%"
        )


compare_datasets(
    iscx, kaggle,
    "ISCX", "Kaggle"
)

compare_datasets(
    phi, kaggle,
    "PhiUSIIL", "Kaggle"
)

compare_datasets(
    phi, iscx,
    "PhiUSIIL", "ISCX"
)

# Combined analysis
combined = pd.concat(
    [phi, iscx, kaggle],
    ignore_index=True
)

conflicts = combined.groupby("key")["label"].nunique()

print("\n===== COMBINED SUMMARY =====")

print("Total records:", len(combined))

print(
    "Unique comparison keys:",
    combined["key"].nunique()
)

print(
    "Repeated comparison keys:",
    combined.duplicated(subset=["key"]).sum()
)

print(
    "Potential conflicting keys:",
    (conflicts > 1).sum()
)

print("\nOverlap analysis completed.")