import pandas as pd
import tldextract

from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"

urls = pd.read_csv(
    DATA_DIR / "merged_urls_v2.csv",
    usecols=["URL"]
)

assignments = pd.read_csv(
    DATA_DIR / "split_assignments_v2.csv",
    usecols=["source_index", "split"]
)

# Combine URLs with partition information
df = assignments.copy()

df["URL"] = urls.iloc[
    df["source_index"].to_numpy()
]["URL"].to_numpy()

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


print("Checking domain partitions...")

df["Domain"] = df["URL"].apply(get_domain)

domains = [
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

for domain in domains:

    data = df[df["Domain"] == domain]

    results.append({
        "Domain": domain,
        "Training": (data["split"] == "train").sum(),
        "Validation": (data["split"] == "validation").sum(),
        "Testing": (data["split"] == "test").sum(),
        "Total": len(data)
    })

results_df = pd.DataFrame(results)

print("\n===== DOMAIN PARTITION ANALYSIS =====")

print(results_df.to_string(index=False))

# Verify domain leakage
partition_counts = df.groupby(
    "Domain"
)["split"].nunique()

print("\n===== LEAKAGE ANALYSIS =====")

print("Total unique domains:", df["Domain"].nunique())

print(
    "Domains appearing in multiple partitions:",
    (partition_counts > 1).sum()
)

print(
    "Invalid domains:",
    df["Domain"].isna().sum()
)

print("\nAnalysis completed successfully.")