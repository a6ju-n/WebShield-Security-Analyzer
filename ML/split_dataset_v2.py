import pandas as pd
import numpy as np
import tldextract

from pathlib import Path
from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"

print("Loading V2 datasets...")

features = pd.read_csv(DATA_DIR / "features_v2.csv")

urls = pd.read_csv(
    DATA_DIR / "merged_urls_v2.csv",
    usecols=["URL", "label"]
)

print("Feature dataset shape:", features.shape)

# Verify data alignment
assert features["source_index"].is_unique

original = urls.iloc[
    features["source_index"].to_numpy()
].reset_index(drop=True)

assert np.array_equal(
    original["label"].to_numpy(),
    features["label"].to_numpy()
)

# Offline domain extraction
extract = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None
)


def get_domain(url):

    try:
        if "://" not in url and not url.startswith("//"):
            url = "//" + url

        host = urlsplit(url).hostname

        if not host:
            return None

        host = host.lower().rstrip(".")

        result = extract(host)

        return (
            result.top_domain_under_public_suffix
            or host
        )

    except ValueError:
        return None


print("\nExtracting domain groups...")

groups = original["URL"].apply(get_domain)

if groups.isna().any():
    raise ValueError("Invalid domain groups detected.")

print("Unique domain groups:", groups.nunique())

# Validate features
metadata = ["label", "source_index", "source"]

X = features.drop(columns=metadata)
y = features["label"]

assert X.shape[1] == 36
assert np.isfinite(X.to_numpy()).all()

print("Total ML features:", X.shape[1])

# Convert domains into numerical group IDs
group_ids = pd.factorize(groups)[0]


# Select a split close to target size and class ratio
def find_best_split(indices, test_size, seed):

    splitter = GroupShuffleSplit(
        n_splits=20,
        test_size=test_size,
        random_state=seed
    )

    subset_groups = group_ids[indices]
    subset_y = y.to_numpy()[indices]

    best_score = float("inf")
    best_split = None

    for train_rel, test_rel in splitter.split(
        indices,
        subset_y,
        subset_groups
    ):

        size_difference = abs(
            len(test_rel) / len(indices) - test_size
        )

        class_difference = abs(
            subset_y[test_rel].mean() - subset_y.mean()
        )

        score = size_difference + class_difference

        if score < best_score:
            best_score = score

            best_split = (
                indices[train_rel],
                indices[test_rel]
            )

    return best_split


print("\nSplitting training dataset...")

all_indices = np.arange(len(features))

train_idx, temp_idx = find_best_split(
    all_indices,
    test_size=0.30,
    seed=42
)

print("Splitting validation and test datasets...")

val_idx, test_idx = find_best_split(
    temp_idx,
    test_size=0.50,
    seed=43
)

# Domain leakage verification
train_domains = set(group_ids[train_idx])
val_domains = set(group_ids[val_idx])
test_domains = set(group_ids[test_idx])

print("\n===== DOMAIN LEAKAGE CHECK =====")

print(
    "Training vs Validation:",
    len(train_domains & val_domains)
)

print(
    "Training vs Testing:",
    len(train_domains & test_domains)
)

print(
    "Validation vs Testing:",
    len(val_domains & test_domains)
)

assert train_domains.isdisjoint(val_domains)
assert train_domains.isdisjoint(test_domains)
assert val_domains.isdisjoint(test_domains)

assert (
    len(train_idx) + len(val_idx) + len(test_idx)
    == len(features)
)

print("\nDomain leakage check passed.")

# Save partition assignments for reproducibility
assignments = features[
    ["source_index", "source", "label"]
].copy()

assignments["split"] = ""

# Save datasets
for name, indices in [
    ("train", train_idx),
    ("validation", val_idx),
    ("test", test_idx)
]:

    dataset = features.iloc[indices].copy()

    assignments.loc[indices, "split"] = name

    print("\n" + "=" * 45)
    print(name.upper(), "DATASET")
    print("=" * 45)

    print("Total records:", len(dataset))

    print(
        "Percentage:",
        round(len(dataset) / len(features) * 100, 2),
        "%"
    )

    print(
        "Unique domain groups:",
        len(set(group_ids[indices]))
    )

    print("\nClass distribution:")
    print(dataset["label"].value_counts())

    print("\nClass percentage:")
    print(
        dataset["label"].value_counts(
            normalize=True
        ) * 100
    )

    print("\nSource distribution:")
    print(dataset["source"].value_counts())

    # Remove metadata from model datasets
    dataset = dataset.drop(
        columns=["source_index", "source"]
    )

    dataset.to_csv(
        DATA_DIR / f"{name}_v2.csv",
        index=False
    )

assignments.to_csv(
    DATA_DIR / "split_assignments_v2.csv",
    index=False
)

print("\n===== SPLITTING COMPLETED =====")

print("Training records:", len(train_idx))
print("Validation records:", len(val_idx))
print("Testing records:", len(test_idx))

print("\nAll datasets saved successfully.")