# Feature engineering

The V2 extractor reads 36 numeric features from URL structure. It normalizes the root slash and removes scheme dependence. URL, domain, path and query length, digit and letter ratios, punctuation, path depth, counts, port presence and Shannon entropy form the structural view. Domain extraction uses the bundled suffix list offline. V2.1 also removes a conventional www subdomain when an identifiable registered domain exists.

The deployment path orders float32 columns by feature_names_in_. ML/models/production/manifest.json contains the full order. source_index, source and label never enter the input matrix.

The V3 text view removes the HTTP scheme, leading double slash, fragment and lone trailing root slash. The character vectorizer lowercases and applies 3–5 character n-grams and sublinear term frequency. The original vocabulary came from a seeded training sample of up to 50,000 URLs. IDF used training records only. Inference uses transform without fitting.

Each estimator's classes_ array identifies column 0 by label. The selected risk score is half the RF phishing score plus half the text phishing score. A score at or above 0.403536363374619 is flagged. Rule evidence and administrator policies stay separate. Feature importance describes the forest globally and does not explain individual predictions.
