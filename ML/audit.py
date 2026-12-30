"""Read-only audit of existing model artifacts and partition assignments."""
import json
from pathlib import Path
from time import perf_counter
import numpy as np
import pandas as pd
import sklearn
from .inference import score_urls, MODEL_NAMES, thresholds, load_artifact, FILES, hybrid_config
from .external_evaluation import url_key

BASE = Path(__file__).resolve().parent


def main():
    data = BASE / "datasets/processed/v2"
    urls = pd.read_csv(data / "merged_urls_v2.csv")
    assignments = pd.read_csv(data / "split_assignments_v2.csv")
    assert assignments.source_index.is_unique
    assert len(assignments) == len(urls)
    assert set(assignments.source_index) == set(range(len(urls)))
    aligned = urls.iloc[assignments.source_index.to_numpy()]
    assert np.array_equal(aligned.label.to_numpy(), assignments.label.to_numpy())
    assert np.array_equal(aligned.source.to_numpy(), assignments.source.to_numpy())
    groups = aligned.URL.map(lambda u: (url_key(u) or (None,))[0])
    assert not groups.isna().any()
    grouped = pd.DataFrame({"domain": groups.to_numpy(), "split": assignments.split})
    overlap = int((grouped.groupby("domain").split.nunique() > 1).sum())
    assert overlap == 0
    print("Partition records:", assignments.split.value_counts().to_dict())
    print("Unique domains:", groups.nunique(), "overlap:", overlap)
    sample = pd.read_csv(BASE / "models/v31/diagnostic_predictions_v31.csv")
    start = perf_counter()
    scores = score_urls(sample.URL)
    elapsed = perf_counter() - start
    for name, column in [("v2_rf_default", "RF_Score"), ("v3_tfidf_default", "TFIDF_Score"), ("v31_hybrid", "Hybrid_Score")]:
        np.testing.assert_allclose(scores[name], sample[column], atol=1e-6)
    print("All 7 model configurations load; historical diagnostic scores reproduce.")
    for name in MODEL_NAMES:
        print(name, "threshold", thresholds()[name], "class-0 score range",
              float(min(scores[name])), float(max(scores[name])))
    print("scikit-learn:", sklearn.__version__, "cold all-model diagnostic seconds:", elapsed)
    # Check complete validation score alignment (no held-out test scoring).
    from sklearn.metrics import roc_auc_score
    validation = assignments[assignments.split == "validation"].reset_index(drop=True)
    y = validation.label.to_numpy() == 0
    structural = pd.read_csv(data / "features_v2.csv").set_index("source_index")
    aligned_features = structural.loc[validation.source_index]
    assert np.array_equal(aligned_features.label.to_numpy(), validation.label.to_numpy())
    rf = load_artifact(FILES["v2_rf_default"])
    rf_scores = rf.predict_proba(aligned_features[list(rf.feature_names_in_)].astype("float32"))[:, list(rf.classes_).index(0)]
    tf_scores = np.load(BASE / "models/v3/TFIDF_Default_scores.npy")
    assert len(tf_scores) == len(y)
    # Verify exact replay of a fixed validation sample through both raw-text encoders.
    positions = np.linspace(0, len(validation)-1, 128, dtype=int)
    texts = urls.iloc[validation.iloc[positions].source_index].URL
    replay = score_urls(texts, names=("v2_rf_default", "v3_tfidf_default"))
    np.testing.assert_allclose(replay["v2_rf_default"], rf_scores[positions], atol=1e-6)
    np.testing.assert_allclose(replay["v3_tfidf_default"], tf_scores[positions], atol=1e-6)
    cfg = hybrid_config()
    hybrid_scores = cfg["RF_Weight"]*rf_scores + cfg["TFIDF_Weight"]*tf_scores
    auc = roc_auc_score(y, hybrid_scores)
    np.testing.assert_allclose(auc, cfg["ROC_AUC"], atol=1e-6)
    print("Validation alignment verified: 128 raw URLs replayed; V3.1 ROC-AUC", auc)


if __name__ == "__main__":
    main()


