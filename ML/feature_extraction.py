import pandas as pd
import ipaddress
from urllib.parse import urlsplit
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "datasets/processed/cleaned_urls.csv"
OUTPUT_FILE = BASE_DIR / "datasets/processed/features.csv"


def extract_features(url):

    url = str(url).strip()

    if not url:
        return None

    if "://" not in url:
        url = "http://" + url

    try:
        parsed = urlsplit(url)
        domain = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return None

    if not domain or parsed.scheme not in ("http", "https"):
        return None

    length = len(url)

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(domain)
        is_ip = 1
    except ValueError:
        is_ip = 0

    # Character counts
    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    special = sum(not c.isalnum() for c in url)

    features = {
        "URLLength": length,
        "DomainLength": len(domain),
        "IsDomainIP": is_ip,
        "IsHTTPS": int(parsed.scheme == "https"),
        "DotCount": url.count("."),
        "HyphenCount": url.count("-"),
        "AtCount": url.count("@"),
        "DigitCount": digits,
        "DigitRatio": digits / length,
        "LetterCount": letters,
        "LetterRatio": letters / length,
        "SpecialCharCount": special,
        "SpecialCharRatio": special / length,
        "PathLength": len(parsed.path),
        "QueryLength": len(parsed.query),
        "SlashCount": url.count("/"),
        "EqualCount": url.count("="),
        "AmpersandCount": url.count("&"),
        "PercentCount": url.count("%"),
        "HasPort": int(port is not None)
    }

    return features


def process_dataset():

    print("Loading cleaned dataset...")

    df = pd.read_csv(INPUT_FILE)

    print("Total records:", len(df))

    records = []
    skipped = 0

    print("\nStarting feature extraction...")

    for index, row in enumerate(df.itertuples(index=False), 1):

        features = extract_features(row.URL)

        if features is None:
            skipped += 1
            continue

        features["label"] = row.label
        features["source_index"] = index - 1

        records.append(features)

        if index % 10000 == 0:
            print(f"Processed {index} / {len(df)} records")

    feature_df = pd.DataFrame(records)

    feature_df.to_csv(OUTPUT_FILE, index=False)

    print("\n===== FEATURE EXTRACTION COMPLETED =====")

    print("Dataset shape:", feature_df.shape)
    print("Total features:", len(feature_df.columns) - 2)
    print("Skipped records:", skipped)

    print("\nMissing values:")
    print(feature_df.isnull().sum())

    print("\nClass distribution:")
    print(feature_df["label"].value_counts())

    print("\nSaved to:", OUTPUT_FILE)


if __name__ == "__main__":
    process_dataset()