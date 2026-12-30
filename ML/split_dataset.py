import pandas as pd
import tldextract
from pathlib import Path
from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed"

# Load datasets
features = pd.read_csv(DATA_DIR / "features.csv")
urls = pd.read_csv(DATA_DIR / "cleaned_urls.csv")

print("Dataset loaded successfully")
print("Dataset shape:", features.shape)

# Use offline domain extraction
extract = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None
)


def get_domain(url):

    if "://" not in url:
        url = "http://" + url

    host = urlsplit(url).hostname or ""

    result = extract(host)

    return result.top_domain_under_public_suffix or host


# Retrieve original URLs
original_urls = urls.iloc[
    features["source_index"].to_numpy()
]["URL"].reset_index(drop=True)

print("Extracting domain groups...")

groups = original_urls.apply(get_domain)

# Separate features and target
X = features.drop(columns=["label", "source_index"])
y = features["label"]

print("Total features:", X.shape[1])
print("Unique domain groups:", groups.nunique())

# First split: 70% training, 30% remaining
split1 = GroupShuffleSplit(
    n_splits=1,
    test_size=0.30,
    random_state=42
)

train_idx, temp_idx = next(
    split1.split(X, y, groups)
)

# Second split: 15% validation, 15% testing
split2 = GroupShuffleSplit(
    n_splits=1,
    test_size=0.50,
    random_state=42
)

val_relative, test_relative = next(
    split2.split(
        X.iloc[temp_idx],
        y.iloc[temp_idx],
        groups.iloc[temp_idx]
    )
)

val_idx = temp_idx[val_relative]
test_idx = temp_idx[test_relative]

# Verify domain separation
train_domains = set(groups.iloc[train_idx])
val_domains = set(groups.iloc[val_idx])
test_domains = set(groups.iloc[test_idx])

assert train_domains.isdisjoint(val_domains)
assert train_domains.isdisjoint(test_domains)
assert val_domains.isdisjoint(test_domains)

print("\nDomain leakage check passed.")

# Save datasets
for name, indices in [
    ("train", train_idx),
    ("validation", val_idx),
    ("test", test_idx)
]:

    dataset = features.iloc[indices].copy()

    dataset.drop(
        columns=["source_index"]
    ).to_csv(
        DATA_DIR / f"{name}.csv",
        index=False
    )

    print(f"\n===== {name.upper()} DATASET =====")

    print("Total records:", len(dataset))

    print(
        "Percentage:",
        round(len(dataset) / len(features) * 100, 2),
        "%"
    )

    print("\nClass distribution:")
    print(dataset["label"].value_counts())

    print("\nClass percentage:")
    print(dataset["label"].value_counts(normalize=True) * 100)

print("\nDataset splitting completed successfully.")