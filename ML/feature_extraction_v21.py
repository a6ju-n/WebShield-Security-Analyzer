import pandas as pd
import ipaddress
import math
import re
import tldextract

from pathlib import Path
from collections import Counter
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "datasets/processed/v2"

INPUT_FILE = DATA_DIR / "merged_urls_v2.csv"
OUTPUT_FILE = DATA_DIR / "features_v21.csv"
# Offline domain extraction
extract = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None
)


# Shannon entropy
def calculate_entropy(text):

    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


# Extract URL features
def extract_features(url):

    if not isinstance(url, str):
        return None

    url = url.strip()

    if not url:
        return None

    try:

        if not re.match(
            r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url
        ) and not url.startswith("//"):

            url = "//" + url

        parsed = urlsplit(url)

        if parsed.scheme not in ("", "http", "https"):
            return None

        host = parsed.hostname

        if not host:
            return None

        host = host.lower()

# Normalize conventional WWW subdomain
        domain_parts = extract(host)

        if (
               domain_parts.subdomain == "www"
            and domain_parts.domain
            and domain_parts.suffix
            ):
              host = domain_parts.top_domain_under_public_suffix

        port = parsed.port

        path = parsed.path
        query = parsed.query

        # Normalize root slash
        if path == "/":
            path = ""

    except (ValueError, TypeError):
        return None

    # Domain extraction
    domain_info = extract(host)

    subdomain = domain_info.subdomain
    domain = domain_info.domain
    suffix = domain_info.suffix

    # Scheme-independent URL representation
    authority = host

    if port is not None:
        authority += f":{port}"

    normalized_url = authority + path

    if query:
        normalized_url += "?" + query

    length = len(normalized_url)

    # IP address detection
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0

    # Character calculations
    digits = sum(c.isdigit() for c in normalized_url)

    letters = sum(c.isalpha() for c in normalized_url)

    special = sum(
        not c.isalnum() for c in normalized_url
    )

    domain_digits = sum(c.isdigit() for c in host)

    # Path components
    path_parts = [
        part for part in path.split("/") if part
    ]

    # Extract numerical features
    features = {

        # URL structure
        "URLLength": length,
        "DomainLength": len(host),
        "PathLength": len(path),
        "QueryLength": len(query),

        # Domain features
        "IsDomainIP": is_ip,
        "SubdomainCount": (
            len(subdomain.split(".")) if subdomain else 0
        ),
        "SubdomainLength": len(subdomain),
        "DomainNameLength": len(domain),
        "TLDLength": len(suffix),
        "DomainDigitCount": domain_digits,
        "DomainDigitRatio": domain_digits / len(host),
        "DomainHyphenCount": host.count("-"),

        # Character features
        "DigitCount": digits,
        "DigitRatio": digits / length,
        "LetterCount": letters,
        "LetterRatio": letters / length,
        "SpecialCharCount": special,
        "SpecialCharRatio": special / length,

        # Symbol features
        "DotCount": normalized_url.count("."),
        "HyphenCount": normalized_url.count("-"),
        "AtCount": parsed.netloc.count("@") + path.count("@") + query.count("@"),
        "UnderscoreCount": normalized_url.count("_"),
        "EqualCount": normalized_url.count("="),
        "AmpersandCount": normalized_url.count("&"),
        "PercentCount": normalized_url.count("%"),

        # Path features
        "PathDepth": len(path_parts),
        "LongestPathSegment": max(
            (len(part) for part in path_parts),
            default=0
        ),
        "PathRatio": len(path) / length,
        "QueryRatio": len(query) / length,
        "DomainRatio": len(host) / length,

        # Additional features
        "HasPort": int(port is not None),
        "HasQuery": int(bool(query)),
        "ParameterCount": (
            query.count("&") + 1 if query else 0
        ),

        # Entropy features
        "URLEntropy": calculate_entropy(normalized_url),
        "DomainEntropy": calculate_entropy(host),
        "PathEntropy": calculate_entropy(path)
    }

    return features


def process_dataset():

    print("Loading V2 dataset...")

    total = 0
    processed = 0
    skipped = 0

    first_chunk = True

    # Process in chunks to reduce RAM usage
    for chunk in pd.read_csv(
        INPUT_FILE,
        chunksize=25000
    ):

        records = []

        for index, row in chunk.iterrows():

            total += 1

            features = extract_features(row["URL"])

            if features is None:
                skipped += 1
                continue

            features["label"] = row["label"]

            # Metadata for grouping and evaluation
            features["source_index"] = index
            features["source"] = row["source"]

            records.append(features)

            processed += 1

        if not records:
            continue

        feature_df = pd.DataFrame(records)

        feature_df.to_csv(
            OUTPUT_FILE,
            mode="w" if first_chunk else "a",
            header=first_chunk,
            index=False
        )

        first_chunk = False

        print(f"Processed {total:,} records")

    if first_chunk:
        raise ValueError("No valid records extracted.")

    print("\n===== FEATURE EXTRACTION COMPLETED =====")

    print("Total records:", total)
    print("Successfully processed:", processed)
    print("Skipped records:", skipped)
    print("Total ML features:", len(feature_df.columns) - 3)

    print("\nSaved to:", OUTPUT_FILE)

    # Test normalization consistency
    print("\n===== NORMALIZATION TEST =====")

    url1 = extract_features("https://www.google.com")
    url2 = extract_features("https://www.google.com/")
    url3 = extract_features("www.google.com")

    print("Root slash consistency:", url1 == url2)
    print("Scheme consistency:", url1 == url3)
    print("\n===== V2.1 NORMALIZATION TEST =====")

    test_pairs = [
        (
            "https://www.example.com",
            "https://example.com"
        ),
        (
            "https://www.example.org/about",
            "https://example.org/about"
        ),
        (
            "https://www.example.co.uk/contact",
            "https://example.co.uk/contact"
        )
    ]

    for first, second in test_pairs:

        first_features = extract_features(first)
        second_features = extract_features(second)

        consistent = (
            first_features is not None
            and first_features == second_features
        )

        print(f"{first} -> {consistent}")


if __name__ == "__main__":
    process_dataset()