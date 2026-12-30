"""Generate research figures from saved validation evidence only."""
from pathlib import Path
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

BASE = Path(__file__).resolve().parent
OUT = BASE / "graphs/final"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="whitegrid", palette="colorblind")
    frames = []
    for version, filename in (
        ("V2", "v2/model_comparison_v2.csv"),
        ("V2.1", "v21/model_comparison_v21.csv"),
        ("V3", "v3/tfidf_comparison_v3.csv"),
    ):
        table = pd.read_csv(BASE / "models" / filename)
        table["Experiment"] = version + " " + table.Model.str.replace("_", " ")
        frames.append(table)
    data = pd.concat(frames, ignore_index=True)
    cfg = json.loads((BASE / "models/v31/hybrid_config.json").read_text())
    hybrid = pd.DataFrame([dict(Experiment="V3.1 Hybrid", Validation_Accuracy=cfg["Accuracy"],
                                F1_Score=cfg["F1"], Precision=cfg["Precision"], Recall=cfg["Recall"],
                                ROC_AUC=cfg["ROC_AUC"], FPR=cfg["FPR"], FNR=cfg["FNR"],
                                TP=cfg["TP"], TN=cfg["TN"], FP=cfg["FP"], FN=cfg["FN"])])
    data = pd.concat([data, hybrid], ignore_index=True)
    data.to_csv(OUT / "validation_comparison.csv", index=False)

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(OUT / (name + ".png"), dpi=300, bbox_inches="tight")
        plt.close(fig)

    fig, ax = plt.subplots(figsize=(11, 7))
    display = data.set_index("Experiment")[["Validation_Accuracy", "F1_Score", "Recall"]].mul(100)
    display.plot.barh(ax=ax)
    ax.set(xlabel="Validation metric (%)", ylabel="", xlim=(0, 100), title="WebShield model comparison — validation only")
    save(fig, "validation_comparison")

    fig, ax = plt.subplots(figsize=(11, 7))
    data.set_index("Experiment")[["FPR", "FNR"]].mul(100).plot.barh(ax=ax)
    ax.axvline(5, color="black", ls="--", label="5% FPR objective")
    ax.legend()
    ax.set(xlabel="Error rate (%)", ylabel="", title="Validation false-positive and false-negative rates")
    save(fig, "validation_errors")

    fig, ax = plt.subplots(figsize=(5.8, 4.5))
    sns.heatmap([[cfg["TN"], cfg["FP"]], [cfg["FN"], cfg["TP"]]], annot=True, fmt=".0f",
                cmap="Blues", cbar=False, xticklabels=["Legitimate", "Phishing"],
                yticklabels=["Legitimate", "Phishing"], ax=ax)
    ax.set(xlabel="Predicted", ylabel="Actual", title="V3.1 hybrid — validation confusion matrix")
    save(fig, "hybrid_confusion")

    assignments = pd.read_csv(BASE / "datasets/processed/v2/split_assignments_v2.csv")
    counts = pd.crosstab(assignments.split, assignments.label).rename(columns={0:"Phishing", 1:"Legitimate"})
    counts.to_csv(OUT / "partition_counts.csv")
    fig, ax = plt.subplots(figsize=(7, 4.5))
    counts.reindex(["train", "validation", "test"]).plot.bar(ax=ax, rot=0)
    ax.set(ylabel="URL records", xlabel="Partition", title="V2 domain-disjoint dataset partitions")
    save(fig, "partition_distribution")

    for metric in ["Accuracy", "F1"]:
        val = "Validation_Accuracy" if metric == "Accuracy" else "F1_Score"
        part = data.dropna(subset=["Training_" + metric, val]).set_index("Experiment")
        fig, ax = plt.subplots(figsize=(11, 6))
        part[["Training_" + metric, val]].mul(100).plot.barh(ax=ax)
        ax.set(xlabel=metric + " (%)", ylabel="", xlim=(0, 100), title=f"Training versus validation {metric}")
        save(fig, "training_validation_" + metric.lower())

    print("Saved validation comparison tables and six figures to", OUT)


if __name__ == "__main__":
    main()
