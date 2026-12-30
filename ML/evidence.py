"""Additional figures from existing records. Never score the internal test again."""
import json
from time import perf_counter
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import roc_curve, precision_recall_curve
from sklearn.calibration import calibration_curve
from .selection import DATA, OUT, GRAPHS, partition
from .inference import ROOT, MODEL_NAMES, load_artifact, FILES, score_urls


def save(name, title, xlabel="", ylabel=""):
    plt.title(title)
    plt.xlabel(xlabel)
    plt.ylabel(ylabel)
    plt.tight_layout()
    plt.savefig(GRAPHS / (name+".png"), dpi=300, bbox_inches="tight")
    plt.close()


def main():
    sns.set_theme(style="whitegrid",palette="colorblind")
    GRAPHS.mkdir(exist_ok=True, parents=True)
    cfg = json.loads((OUT/"manifest.json").read_text())
    test = json.loads((OUT/"internal_test.json").read_text())
    records = pd.DataFrame([cfg["validation"],test],index=["validation","internal test"])
    records.to_csv(GRAPHS/"frozen_results.csv")
    scores = np.load(OUT/"validation.npz")
    y = scores["y"] == 0
    for name in ("ROC","Precision recall","Calibration"):
        plt.figure(figsize=(7,5))
        for col,label in [("v2_rf_default","RF V2"),("v3_tfidf_default","TF-IDF V3"),("selected","Hybrid")]:
            s = scores[col]
            if name == "ROC":
                x,z,_ = roc_curve(y,s)
                axes = ("False-positive rate","Recall")
            elif name == "Precision recall":
                z,x,_ = precision_recall_curve(y,s)
                axes = ("Recall","Precision")
            else:
                z,x = calibration_curve(y,s,n_bins=15)
                axes = ("Mean risk score","Observed phishing fraction")
            plt.plot(x,z,label=label)
        if name != "Precision recall":
            plt.plot([0,1],[0,1],ls=":",color="gray")
        plt.legend()
        save(name.lower().replace(" ","_"), name+" on validation",*axes)
    fpr,recall,t=roc_curve(y,scores["selected"])
    plt.plot(t[1:],fpr[1:],label="False-positive rate")
    plt.plot(t[1:],recall[1:],label="Recall")
    plt.axvline(cfg["threshold"],label="Frozen threshold",ls="--",color="black")
    plt.legend()
    save("threshold","Hybrid operating point on validation","Threshold","Rate")
    pairs=pd.read_csv(GRAPHS/"validation_pairs.csv")
    plt.figure(figsize=(10,6))
    for (rf,txt),g in pairs.groupby(["rf","text"]):
        g = g.sort_values("rf_weight")
        plt.plot(g.rf_weight,g.recall,label=rf+" + "+txt)
    plt.legend(fontsize=8,ncol=2)
    save("weights","Hybrid validation recall at up to 5% false positives","Forest weight","Recall")
    sources=pd.read_csv(GRAPHS/"validation_sources.csv").set_index("source")
    sources.loc[["Kaggle","PhiUSIIL"],["phishing_fraction","disagreement"]].plot.bar(rot=0)
    save("bias","Source composition and classifier disagreement on validation","Source","Fraction")
    val=partition("validation")
    train=pd.read_csv(DATA/"train_v2.csv",nrows=50000).drop(columns=["label"])
    plt.figure(figsize=(16,14))
    sns.heatmap(train.corr(),cmap="vlag",center=0,vmin=-1,vmax=1,xticklabels=True,yticklabels=True)
    plt.xticks(fontsize=8,rotation=90)
    plt.yticks(fontsize=8)
    save("correlation","Structural correlation | first 50,000 training records")
    rf=load_artifact(FILES[cfg["rf"]])
    pd.Series(rf.feature_importances_,index=rf.feature_names_in_).nlargest(12).sort_values().plot.barh(figsize=(8,5))
    save("importance","RF V2 default | top structural features","Impurity importance")
    for label, group in val.groupby("label"):
        plt.hist(group.URL.str.len().clip(upper=300), bins=np.arange(0,311,10),
                 histtype="step",lw=2,label="Phishing" if label==0 else "Legitimate")
    plt.legend()
    save("url_length","Validation URL lengths | 300+ grouped","Characters","Records")
    counts=pd.read_csv(GRAPHS/"partition_counts.csv",index_col=0)
    counts.sum().plot.bar(rot=0)
    save("classes","Merged dataset class distribution","","Records")
    v1=len(pd.read_csv(DATA.parent/"cleaned_urls.csv",usecols=["label"]))
    pd.Series({"V1 cleaned":v1,"V2 merged":counts.values.sum()}).plot.bar(rot=0)
    save("sizes","Dataset size comparison","","Records")
    conflicts=pd.read_csv(DATA/"conflicting_urls.csv",usecols=["label"])
    conflicts.label.value_counts().rename(index={0:"Phishing",1:"Legitimate"}).plot.bar(rot=0)
    save("preprocessing","Records excluded for conflicting labels","","Rows before conflict removal")
    comp=pd.read_csv(GRAPHS/"validation_comparison.csv").set_index("Experiment")
    comp.Training_Time.dropna().plot.barh(figsize=(9,6))
    save("training_time","Recorded estimator training times | excludes vectorization","Seconds")
    latency={}
    urls=val.URL.sample(20,random_state=42).tolist()
    for name in MODEL_NAMES:
        score_urls(urls[:1],[name])
        samples=[]
        for u in urls:
            start=perf_counter()
            score_urls([u],[name])
            samples.append((perf_counter()-start)*1000)
        latency[name]=np.median(samples)
    pd.Series(latency,name="median_ms").to_csv(GRAPHS/"latency.csv")
    pd.Series(latency).plot.barh(figsize=(8,5))
    save("latency","Warm inference | 20 validation URLs per model","Median milliseconds including preprocessing")
    sns.heatmap([[test["tn"],test["fp"]],[test["fn"],test["tp"]]],annot=True,fmt="d",cmap="Blues",
                xticklabels=["Legitimate","Phishing"],yticklabels=["Legitimate","Phishing"],cbar=False)
    save("test_confusion","Frozen hybrid | internal test","Predicted","Actual")
    external=ROOT/"v32/external/external_metrics.csv"
    if external.exists():
        ext=pd.read_csv(external).set_index("model").loc["v31_hybrid"]
        pd.DataFrame({"Internal":pd.Series(test),"External":ext}).loc[["accuracy","recall","fpr","f1"]].astype(float).plot.bar(rot=0)
        save("external","Independent versus internal performance","","Fraction")
    print("Figures",len(list(GRAPHS.glob("*.png"))))


if __name__=="__main__":
    main()
