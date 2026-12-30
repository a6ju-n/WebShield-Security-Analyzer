"""Compare eight pairs on validation. Freeze before the one-time test."""
import argparse
import json
from importlib.metadata import version
from datetime import datetime, timezone
from time import perf_counter

import numpy as np
import pandas as pd
import psutil
from sklearn.metrics import roc_curve
from .external_evaluation import BASE, sha256, metric_row
from .inference import ROOT, FILES, MODEL_NAMES, score_urls, load_artifact

DATA = BASE / "datasets/processed/v2"
OUT = ROOT / "production"
GRAPHS = BASE / "graphs/final"
MANIFEST = OUT / "manifest.json"
VEC = "v3/tfidf_vectorizer_v3.joblib"


def partition(name):
    raw = pd.read_csv(DATA / "merged_urls_v2.csv")
    groups = pd.read_csv(DATA / "split_assignments_v2.csv")
    if not groups.source_index.is_unique or not np.array_equal(np.sort(groups.source_index), np.arange(len(raw))):
        raise ValueError("Assignment mismatch")
    subset = groups[groups.split == name]
    rows = raw.iloc[subset.source_index].reset_index(drop=True)
    if len(rows) != {"validation": 115955, "test": 111578}[name] or not np.array_equal(
            rows[["label","source"]].values, subset[["label","source"]].values):
        raise ValueError("Unexpected partition or misaligned labels")
    return rows


def best_threshold(y, scores):
    fpr, recall, cutoffs = roc_curve(y == 0, scores, drop_intermediate=False)
    valid = np.flatnonzero((fpr <= .05) & np.isfinite(cutoffs))
    if not valid.size:
        raise ValueError("No feasible operating point")
    return float(cutoffs[valid[np.argmax(recall[valid])]])


def combine(scores, cfg):
    weight = cfg["rf_weight"]
    return weight * scores[cfg["rf"]] + (1-weight) * scores[cfg["text"]]


def predict(urls, cfg):
    return combine(score_urls(urls, (cfg["rf"], cfg["text"])), cfg)


def fingerprint(cfg):
    files = [ROOT / f for f in (FILES[cfg["rf"]], FILES[cfg["text"]], VEC)]
    files += [BASE / f for f in ("inference.py", "feature_extraction_v2.py", "feature_extraction_v21.py",
                                 "selection.py","datasets/processed/v2/merged_urls_v2.csv",
                                 "datasets/processed/v2/split_assignments_v2.csv")]
    return {p.relative_to(BASE).as_posix(): sha256(p) for p in files}


def select():
    if MANIFEST.exists():
        raise SystemExit("Selection already frozen")
    GRAPHS.mkdir(exist_ok=True, parents=True)
    OUT.mkdir(exist_ok=True, parents=True)
    rows = partition("validation")
    y = rows.label.to_numpy()
    parts = {name: [] for name in MODEL_NAMES[:6]}
    for offset in range(0, len(rows), 3000):
        scores = score_urls(rows.URL.iloc[offset:offset+3000], MODEL_NAMES[:6])
        for key in parts:
            parts[key].append(scores[key])
    scores = {k: np.concatenate(v).astype(float) for k,v in parts.items()}
    comparisons = []
    for rf in MODEL_NAMES[:4]:
        for text in MODEL_NAMES[4:6]:
            for w in range(1,20):
                cfg = dict(rf=rf, text=text, rf_weight=w/20)
                s = combine(scores, cfg)
                t = best_threshold(y, s)
                pred = s >= t
                tp = int((pred & (y == 0)).sum())
                fp = int((pred & (y == 1)).sum())
                comparisons.append(dict(**cfg, threshold=t, recall=tp/(y==0).sum(),
                                        fpr=fp/(y==1).sum(), precision=tp/(tp+fp),
                                        f1=2*tp/(tp+fp+(y==0).sum())))
    table = pd.DataFrame(comparisons).sort_values(["recall","precision"], ascending=False)
    table.to_csv(GRAPHS / "validation_pairs.csv", index=False)
    cfg = table.iloc[0][["rf","text","rf_weight","threshold"]].to_dict()
    s = combine(scores,cfg)
    if (cfg["rf"],cfg["text"],cfg["rf_weight"]) == ("v2_rf_default","v3_tfidf_default",.5):
        original = json.loads((ROOT / "v31/hybrid_config.json").read_text())["Threshold"]
        if np.array_equal(s >= original, s >= cfg["threshold"]):
            cfg["threshold"] = original
    cfg.update(version="V3.2", dataset="merged V2", created=datetime.now(timezone.utc).isoformat(),
               selection="Highest validation recall at FPR <= 5%, precision breaks ties",
               labels={"0":"phishing","1":"legitimate"}, text_weight=1-cfg["rf_weight"],
               feature_order=list(load_artifact(FILES[cfg["rf"]]).feature_names_in_),
               extractor=cfg["rf"].split("_")[0], text_extractor="v3",
               libraries={k:version(k) for k in ["scikit-learn","joblib","numpy","pandas","tldextract"]},
               validation=metric_row(y,s,cfg["threshold"]), hashes=fingerprint(cfg),
               internal_results="internal_test.json", external_status="pending")
    cfg["files"] = [FILES[cfg["rf"]],FILES[cfg["text"]],VEC]
    cfg["size_bytes"] = sum((ROOT / f).stat().st_size for f in cfg["files"])
    groups = []
    for name, idx in rows.groupby("source").groups.items():
        groups.append(dict(source=name, records=len(idx), phishing_fraction=float((y[idx]==0).mean()),
                           mean_risk=float(s[idx].mean()), disagreement=float(((scores[cfg['rf']][idx]>=.5) !=
                           (scores[cfg['text']][idx]>=.5)).mean())))
    pd.DataFrame(groups).to_csv(GRAPHS / "validation_sources.csv", index=False)
    np.savez_compressed(OUT / "validation.npz", y=y, selected=s, **scores)
    with MANIFEST.open("x", encoding="utf-8") as stream:
        json.dump(cfg,stream,indent=2)
    print(table.head(8).to_string(index=False))
    print(cfg["validation"])


def test_once():
    cfg = json.loads(MANIFEST.read_text())
    dest = OUT / "internal_test.json"
    if dest.exists() or fingerprint(cfg) != cfg["hashes"]:
        raise SystemExit("Test already completed or frozen inputs changed")
    rows = partition("test")
    process = psutil.Process()
    before = process.memory_info().rss
    start = perf_counter()
    first = predict(["https://example.org"],cfg)
    cold = perf_counter()-start
    latency = []
    for url in rows.URL.sample(64, random_state=42):
        start = perf_counter()
        predict([url],cfg)
        latency.append((perf_counter()-start)*1000)
    start = perf_counter()
    scores = []
    peak = process.memory_info().rss
    for i in range(0,len(rows),3000):
        scores.append(predict(rows.URL.iloc[i:i+3000],cfg))
        peak = max(peak, process.memory_info().rss)
    duration = perf_counter()-start
    result = metric_row(rows.label.to_numpy(), np.concatenate(scores), cfg["threshold"])
    result.update(manifest_sha256=sha256(MANIFEST), cold_seconds=cold, batch_seconds=duration,
                  single_median_ms=float(np.median(latency)), single_p95_ms=float(np.percentile(latency,95)),
                  rss_before_bytes=before, sampled_peak_rss_bytes=peak, size_bytes=cfg["size_bytes"])
    with dest.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,indent=2)
    print(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=["select","test"])
    select() if parser.parse_args().stage == "select" else test_once()
