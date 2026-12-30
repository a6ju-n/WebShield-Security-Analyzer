# Verification record

The Windows project environment ran 25 tests successfully using `python -m unittest test_access test_ml test_extensions -v`. The original seven were retained. Tests use temporary SQLite files, mocked network dependencies and local artifacts. Coverage includes authentication, expiry, password confirmation, CSRF, ownership, migrations, URL features, threshold and label mapping, missing models, feedback, role checks, activation gates, rollback, PDF bytes, Ollama fallback, rate limits, private redirect rejection and the benchmark pipeline with synthetic rows. The synthetic test substitutes the Parquet reader and supplies fake records. It does not measure external accuracy or verify PyArrow parsing.

Local Flask test-client checks returned HTTP 200 on the homepage and a V3.1 prediction for example.org. SQLite integrity was OK, with zero foreign-key errors and unchanged counts of one user and six assessments. JavaScript syntax and installed package consistency were checked. PyArrow is absent. The validation replay verified 128 evenly spaced inputs and matched ROC-AUC 0.944293.

## Internal timing

The evaluation process loaded the selected model and predicted a first example in 1.705 seconds after imports. Single-URL preprocessing and inference on a fixed 64-row sample had a median of 27.85 ms and p95 of 29.01 ms. Batch scoring took 13.90 seconds for 111,578 URLs in batches of 3,000. Artifacts occupy 67,457,727 bytes. Sampled peak process RSS was 577,810,432 bytes, including data and Python runtime. RSS was sampled between batches and may miss short peaks.

An earlier Flask cold request took 3.46 seconds including imports. Five warm requests for one example took 26.59–27.33 ms. Direct app startup now preloads the hybrid. No concurrent throughput or live scanner timing claim is made. Real site connections, mobile rendering, Ollama output, full external parsing and feedback training remain unverified.

## URL checker presentation regression

The API flagged both supplied test pages and eight synthetic examples offline. Four had a low separate rule rating. A Node DOM stub verified the headline, destination, score, fallback and escaping. These are development checks, with no independent performance estimate. Additional unit tests cover unrounded decisions and redacted hostnames.
