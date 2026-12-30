"""Explicit local CLI workflow for a versioned text-model update. No web training."""
from datetime import datetime, timezone
from functools import lru_cache
import json
import re

import joblib
import numpy as np
import pandas as pd

from database import db
from .selection import DATA, MANIFEST, VEC, partition
from .external_evaluation import metric_row, sha256, url_key
from .inference import ROOT, FILES, normalize_tfidf, load_artifact, score_urls, hybrid_config


def candidate_path(name):
    if not re.fullmatch(r"candidate-[0-9]{20}",name):
        raise ValueError("Invalid version")
    return ROOT / "candidates" / (name + ".joblib")


def verify_candidate(name,digest):
    path = candidate_path(name)
    if not path.is_file() or sha256(path) != digest:
        raise ValueError("Candidate missing or changed")
    return path


@lru_cache(maxsize=2)
def load_candidate(name):
    with db._connect() as c:
        row=c.execute("SELECT digest FROM model_versions WHERE name=? AND state='active'",(name,)).fetchone()
    if not row:
        raise ValueError("Inactive model")
    return joblib.load(verify_candidate(name,row["digest"]))


def updated_score(urls, model):
    matrix = load_artifact(VEC).transform([normalize_tfidf(u) for u in urls])
    text = model.predict_proba(matrix)[:,list(model.classes_).index(0)]
    rf = score_urls(urls, ["v2_rf_default"])["v2_rf_default"]
    return .5 * rf + .5 * text


def eligible_feedback(rows, raw, assignments):
    # Existing training domains alone cannot enter the independent benchmark.
    train, blocked, known = set(),set(),{}
    for i, split in zip(assignments.source_index, assignments.split):
        item = url_key(raw.URL.iat[i])
        if not item:
            continue
        host,key = item
        if split == "train":
            train.add(host)
            known[key] = int(raw.label.iat[i])
        else:
            blocked.add(host)
    candidates = {}
    conflicts = set()
    for row in rows:
        item = url_key(row["url"])
        if not item:
            continue
        host,key = item
        if host in blocked or host not in train or key in known:
            continue
        if key in candidates and candidates[key]["proposed_label"] != row["proposed_label"]:
            conflicts.add(key)
        candidates[key] = row
    return [v for k,v in candidates.items() if k not in conflicts]


def train_candidate():
    with db._connect() as c:
        approved = c.execute("SELECT * FROM feedback WHERE status='approved' ORDER BY id").fetchall()
    if not approved:
        raise ValueError("No approved feedback")
    raw = pd.read_csv(DATA / "merged_urls_v2.csv")
    assignments = pd.read_csv(DATA / "split_assignments_v2.csv")
    cfg = json.loads(MANIFEST.read_text())
    from .selection import fingerprint
    if fingerprint(cfg) != cfg["hashes"]:
        raise ValueError("Original data or model changed")
    rows = eligible_feedback(approved,raw,assignments)
    if {r["proposed_label"] for r in rows} != {0,1}:
        raise ValueError("Need eligible verified examples of both classes on original training domains")
    model = joblib.load(ROOT / FILES["v3_tfidf_default"])
    x = load_artifact(VEC).transform([normalize_tfidf(r["url"]) for r in rows])
    model.partial_fit(x, np.array([r["proposed_label"] for r in rows]))
    val = partition("validation")
    scores = np.concatenate([updated_score(val.URL.iloc[i:i+3000],model) for i in range(0,len(val),3000)])
    metrics = metric_row(val.label.to_numpy(),scores,hybrid_config()["Threshold"])
    passed = metrics["fpr"] <= .05 and metrics["recall"] >= cfg["validation"]["recall"] and metrics["f1"] >= cfg["validation"]["f1"]
    state = "validated" if passed else "rejected"
    name = datetime.now(timezone.utc).strftime("candidate-%Y%m%d%H%M%S%f")
    path = candidate_path(name)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as stream:
        joblib.dump(model,stream,compress=3)
    path.with_suffix(".json").write_text(json.dumps(dict(metrics=metrics,feedback_ids=[r["id"] for r in rows],
        baseline="V3.1",state=state),indent=2))
    with db._connect() as c:
        c.execute("INSERT INTO model_versions(name,metrics,state,digest) VALUES(?,?,?,?)",
                  (name,json.dumps({k:round(metrics[k],5) for k in ("recall","fpr","f1")}),state,sha256(path)))
        c.execute("INSERT INTO retraining_history(version,action) VALUES(?,?)",(name,state))
    return name+" "+state+". Administrator activation required."

