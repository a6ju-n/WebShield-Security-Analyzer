import pandas as pd
import numpy as np

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"
OUTPUT_DIR = BASE_DIR / "datasets/processed/v21"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

print("Loading V2.1 features...")

features = pd.read_csv(
    DATA_DIR / "features_v21.csv"
)

assignments = pd.read_csv(
    DATA_DIR / "split_assignments_v2.csv"
)

# Verify dataset consistency
assert features["source_index"].is_unique
assert assignments["source_index"].is_unique

assert len(features) == len(assignments)

assert set(features["source_index"]) == set(
    assignments["source_index"]
)

# Merge existing split assignments
merged = features.merge(
    assignments[["source_index", "split", "label"]],
    on="source_index",
    how="inner",
    suffixes=("", "_original"),
    validate="one_to_one"
)

# Verify labels
assert (
    merged["label"] == merged["label_original"]
).all()

merged = merged.drop(columns=["label_original"])

assert merged["split"].isin(
    ["train", "validation", "test"]
).all()

print("\nDataset alignment verified.")

for split in ["train", "validation", "test"]:

    dataset = merged[
        merged["split"] == split
    ].copy()

    dataset = dataset.drop(
        columns=["source_index", "source", "split"]
    )

    assert dataset.shape[1] == 37

    assert np.isfinite(dataset.to_numpy()).all()

    print("\n" + "=" * 40)
    print(split.upper(), "DATASET")
    print("=" * 40)

    print("Shape:", dataset.shape)

    print("\nClass distribution:")
    print(dataset["label"].value_counts())

    dataset.to_csv(
        OUTPUT_DIR / f"{split}_v21.csv",
        index=False
    )

print("\nV2.1 dataset preparation completed.")
print("Original V2 partitions preserved.")