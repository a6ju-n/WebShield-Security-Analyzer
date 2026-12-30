"""Evaluate frozen models on independent URL text. Never contacts dataset URLs.

Inspect schema first:
  python -m ML.external_evaluation --inspect
Then specify verified label values and column names from the dataset card:
  python -m ML.external_evaluation --url-column url --label-column label --benign benign --phishing phishing --timestamp-column first_seen
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
from contextlib import closing
from time import perf_counter
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
import sklearn
from sklearn import metrics
from .inference import MODEL_NAMES, ROOT, FILES, thresholds, score_urls
from .feature_extraction_v2 import extract, extract_features

BASE = Path(__file__).resolve().parent
DEFAULT = BASE / "datasets/external/urls_without_dns.parquet"


def url_key(raw):
    if not isinstance(raw, str) or not raw.strip():
        return None
    raw = raw.strip()
    try:
        parsed = urlsplit(raw if "://" in raw or raw.startswith("//") else "//" + raw)
        host = parsed.hostname
        if parsed.scheme not in ("", "http", "https") or not host:
            return None
        host = host.lower().rstrip(".")
        port = parsed.port
        domain = extract(host).top_domain_under_public_suffix or host
        key = json.dumps([host, port, "" if parsed.path == "/" else parsed.path, parsed.query])
        return domain, key
    except (ValueError, TypeError):
        return None


def known_domains():
    """Conservatively exclude domains from all prior datasets and conflict records."""
    result = set()
    for relative in (
        "processed/cleaned_urls.csv",
        "processed/v2/merged_urls_v2.csv",
        "processed/v2/conflicting_urls.csv",
    ):
        for chunk in pd.read_csv(BASE / "datasets" / relative, usecols=["URL"], chunksize=50000):
            for raw in chunk.URL:
                key = url_key(raw)
                if key:
                    result.add(key[0])
    return result


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def metric_row(labels, scores, threshold):
    y = np.asarray(labels) == 0
    pred = np.asarray(scores) >= threshold
    tn, fp, fn, tp = metrics.confusion_matrix(y, pred, labels=[False, True]).ravel()
    return dict(threshold=threshold, records=len(y), accuracy=metrics.accuracy_score(y, pred),
                precision=metrics.precision_score(y, pred, zero_division=0),
                recall=metrics.recall_score(y, pred, zero_division=0),
                f1=metrics.f1_score(y, pred, zero_division=0),
                specificity=tn/(tn+fp), balanced_accuracy=metrics.balanced_accuracy_score(y, pred),
                roc_auc=metrics.roc_auc_score(y, scores), average_precision=metrics.average_precision_score(y, scores),
                mcc=metrics.matthews_corrcoef(y, pred), fpr=fp/(tn+fp), fnr=fn/(fn+tp),
                tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp), brier=metrics.brier_score_loss(y, scores))


def read_parquet(path):
    import pyarrow.parquet as pq
    return pq.ParquetFile(path)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--file", type=Path, default=DEFAULT)
    p.add_argument("--inspect", action="store_true")
    p.add_argument("--url-column", default="url")
    p.add_argument("--label-column", default="label")
    p.add_argument("--benign", help="Exact benign label in the documented schema")
    p.add_argument("--phishing", help="Exact phishing label in the documented schema")
    p.add_argument("--timestamp-column", default="first_seen")
    p.add_argument("--output", type=Path, default=BASE / "models/v32/external")
    args = p.parse_args(argv)
    if not args.file.is_file():
        p.error(f"Dataset missing: {args.file}. Obtain it from the official DeepURLBench repository.")
    try:
        parquet = read_parquet(args.file)
    except ImportError:
        p.error("Install pyarrow in env before reading parquet.")
    print(f"Records: {parquet.metadata.num_rows:,}; schema:\n{parquet.schema_arrow}")
    if args.inspect:
        if args.label_column:
            if args.label_column not in parquet.schema_arrow.names:
                p.error("Label column not present.")
            distribution = Counter()
            for batch in parquet.iter_batches(columns=[args.label_column], batch_size=100000):
                distribution.update(str(row[args.label_column]) for row in batch.to_pylist())
            print("Label values (verify against official dataset documentation):", dict(distribution))
        return
    if not all([args.url_column, args.label_column, args.benign, args.phishing]) or args.benign == args.phishing:
        p.error("Specify URL and label columns and distinct documented benign/phishing values.")
    cols = [args.url_column, args.label_column]
    if args.timestamp_column:
        cols.append(args.timestamp_column)
    if not set(cols).issubset(parquet.schema_arrow.names):
        p.error("Specified columns not found in parquet schema.")
    if len(set(cols)) != len(cols) or args.benign != "benign" or args.phishing not in ("phishing","phish"):
        p.error("Use distinct fields and documented benign and phishing labels only.")
    args.output.mkdir(parents=True, exist_ok=True)
    freeze_path = args.output / "frozen_protocol.json"
    if freeze_path.exists():
        p.error("Output already contains a frozen protocol. Preserve the original; use a new output directory for a different benchmark.")
    frozen = dict(dataset_sha256=sha256(args.file), mapping={args.benign: 1, args.phishing: 0},
                  columns=cols, thresholds=thresholds(), model_sha256={
                      f: sha256(ROOT / f) for f in [*FILES.values(), "v3/tfidf_vectorizer_v3.joblib", "v31/hybrid_config.json"]
                  }, scope="Evaluation only; exclude all historical domains; no tuning on this benchmark",
                  created_utc=datetime.now(timezone.utc).isoformat(),
                  sklearn_version=sklearn.__version__,
                  preprocessing_sha256={name: sha256(BASE / name) for name in ("inference.py", "feature_extraction_v2.py", "feature_extraction_v21.py", "external_evaluation.py")},
                  partition_sha256=sha256(BASE / "datasets/processed/v2/split_assignments_v2.csv"))
    frozen.update(attribution="Deep Instinct Research Team, DeepURLBench (2025), CC BY-NC 4.0",
                  source="https://huggingface.co/datasets/DeepInstinct/DeepURLBench",
                  metrics="phishing positive; accuracy, precision, recall, F1, specificity, balanced accuracy, AUC, AP, MCC, FPR, FNR, confusion, Brier")
    with freeze_path.open("x",encoding="utf-8") as stream:
        json.dump(frozen,stream,indent=2)
    domains = known_domains()
    counts = Counter()
    label_counts = Counter()
    length_hist = Counter()
    structure = Counter()
    timestamp_min = timestamp_max = None
    labels, scores = [], {name: [] for name in MODEL_NAMES}
    times = 0.0
    # Disk-backed deduplication bounds URL-text memory. No URLs appear in reports.
    with tempfile.TemporaryDirectory() as temp:
        with closing(sqlite3.connect(str(Path(temp) / "staging.db"))) as db:
            db.execute("CREATE TABLE items (key TEXT PRIMARY KEY, url TEXT, label INTEGER, conflict INTEGER DEFAULT 0)")
            for batch in parquet.iter_batches(columns=cols, batch_size=10000):
                for row in batch.to_pylist():
                    counts["input"] += 1
                    raw, label = row[args.url_column], row[args.label_column]
                    if raw is None or label is None:
                        counts["missing_url_or_label"] += 1
                        continue
                    label = str(label)
                    label_counts[label] += 1
                    if label not in frozen["mapping"]:
                        counts["excluded_other_label"] += 1
                        continue
                    key = url_key(raw)
                    if not key:
                        counts["invalid_url"] += 1
                        continue
                    if key[0] in domains:
                        counts["overlapping_domain_records"] += 1
                        continue
                    features = extract_features(raw)
                    if features is None:
                        counts["invalid_url"] += 1
                        continue
                    for field in ("HasQuery","HasPort","IsDomainIP","SubdomainCount","PathLength"):
                        structure[field] += int(features[field] > 0)
                    length_hist[str((len(raw)//50)*50)] += 1
                    if args.timestamp_column:
                        value = pd.to_datetime(row[args.timestamp_column], utc=True, errors="coerce")
                        if pd.notna(value):
                            timestamp_min = value if timestamp_min is None else min(timestamp_min, value)
                            timestamp_max = value if timestamp_max is None else max(timestamp_max, value)
                        else:
                            counts["missing_or_invalid_timestamp"] += 1
                    db.execute("""INSERT INTO items(key,url,label) VALUES(?,?,?)
                        ON CONFLICT(key) DO UPDATE SET conflict=CASE
                        WHEN items.label != excluded.label THEN 1 ELSE items.conflict END""",
                        (key[1], raw, frozen["mapping"][label]))
                    counts["eligible_before_dedup"] += 1
                db.commit()
            distinct, conflicts = db.execute("SELECT COUNT(*), COALESCE(SUM(conflict),0) FROM items").fetchone()
            counts["duplicates"] = counts["eligible_before_dedup"] - distinct
            counts["conflicting_keys"] = conflicts
            counts["evaluated"] = distinct - conflicts
            class_rows = db.execute("SELECT label,COUNT(*) FROM items WHERE conflict=0 GROUP BY label").fetchall()
            inspection = dict(pre_dedup_nonzero_features=dict(structure),counts=dict(counts), raw_labels=dict(label_counts), eligible_classes=dict(class_rows),
                              url_length_bins_50=dict(length_hist),
                              timestamp_min=str(timestamp_min), timestamp_max=str(timestamp_max),
                              historical_domains=len(domains))
            (args.output / "inspection.json").write_text(json.dumps(inspection, indent=2), encoding="utf-8")
            if len(class_rows) != 2:
                raise ValueError("Independent evaluation requires both classes")
            cursor = db.execute("SELECT url,label FROM items WHERE conflict=0 ORDER BY rowid")
            while rows := cursor.fetchmany(2000):
                start = perf_counter()
                batch_scores = score_urls([r[0] for r in rows])
                times += perf_counter() - start
                labels.extend(r[1] for r in rows)
                for name, values in batch_scores.items():
                    scores[name].append(values)
            cursor.close()

    results = [dict(model=name, **metric_row(labels, np.concatenate(scores[name]), frozen["thresholds"][name]))
               for name in MODEL_NAMES]
    pd.DataFrame(results).to_csv(args.output / "external_metrics.csv", index=False)
    print(pd.DataFrame(results).to_string(index=False))
    print(f"Combined batch scoring time: {times:.3f}s; records: {len(labels):,}")


if __name__ == "__main__":
    main()


