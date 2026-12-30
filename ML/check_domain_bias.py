import pandas as pd
import tldextract

from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"

urls = pd.read_csv(
    DATA_DIR / "merged_urls_v2.csv"
)

assignments = pd.read_csv(
    DATA_DIR / "split_assignments_v2.csv"
)

# Use training data only
train_indices = assignments.loc[
    assignments["split"] == "train",
    "source_index"
]

df = urls.iloc[train_indices.to_numpy()].copy()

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

        result = extract(host.lower())

        return (
            result.top_domain_under_public_suffix
            or host.lower()
        )

    except ValueError:
        return None


print("Analysing training domains...")

df["Domain"] = df["URL"].apply(get_domain)

target_domains = [
    "google.com",
    "github.com",
    "youtube.com",
    "instagram.com",
    "amazon.in",
    "amazon.com",
    "wikipedia.org",
    "microsoft.com",
    "python.org",
    "stackoverflow.com",
    "chatgpt.com"
]

results = []

for domain in target_domains:

    data = df[df["Domain"] == domain]

    legitimate = (data["label"] == 1).sum()
    phishing = (data["label"] == 0).sum()

    total = len(data)

    percentage = (
        phishing / total * 100
        if total else None
    )

    print("\n" + "=" * 45)
    print("Domain:", domain)
    print("=" * 45)

    print("Total records:", total)
    print("Legitimate:", legitimate)
    print("Phishing:", phishing)

    if total:

        print(
            f"Phishing percentage: {percentage:.2f}%"
        )

        print("\nSource distribution:")

        print(pd.crosstab(
            data["source"],
            data["label"]
        ))

    else:
        print("Domain absent from training data.")

    results.append({
        "Domain": domain,
        "Total": total,
        "Legitimate": legitimate,
        "Phishing": phishing,
        "Phishing_Percentage": percentage
    })


# Overall domain analysis
domain_stats = pd.crosstab(
    df["Domain"],
    df["label"]
).reindex(columns=[0, 1], fill_value=0)

print("\n===== OVERALL DOMAIN ANALYSIS =====")

print("Unique domains:", len(domain_stats))

print(
    "Only legitimate labels:",
    ((domain_stats[0] == 0) &
     (domain_stats[1] > 0)).sum()
)

print(
    "Only phishing labels:",
    ((domain_stats[0] > 0) &
     (domain_stats[1] == 0)).sum()
)

print(
    "Mixed label domains:",
    ((domain_stats[0] > 0) &
     (domain_stats[1] > 0)).sum()
)

comparison = pd.DataFrame(results)

print("\n===== DOMAIN COMPARISON =====")

print(comparison.to_string(index=False))

comparison.to_csv(
    DATA_DIR / "domain_bias_analysis.csv",
    index=False
)

print("\nDomain analysis completed.")