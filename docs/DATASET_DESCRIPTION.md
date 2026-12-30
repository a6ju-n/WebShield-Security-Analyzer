# Datasets

V1 uses the UCI PhiUSIIL Phishing URL Dataset. The V2 merge combines PhiUSIIL_Phishing_URL_Dataset.csv with benign and phishing records from malicious_phish.csv. Benign_list_big_final.csv was excluded as a separate source after earlier overlap analysis. Historical source files are under ML/datasets/raw. Merged data and the immutable split_assignments_v2.csv are under ML/datasets/processed/v2.

| Partition | Records |
|---|---:|
| Training | 518,087 |
| Validation | 115,955 |
| Internal test | 111,578 |
| Total | 745,620 |

The audit found 312,779 registered-domain groups with zero overlap. Labels use 0 for phishing and 1 for legitimate. Metadata stays out of predictive features.

## Independent evaluation pending

Deep Instinct Research Team (2025), [DeepURLBench](https://huggingface.co/datasets/DeepInstinct/DeepURLBench), CC BY-NC 4.0. Retain credit and the [license](https://creativecommons.org/licenses/by-nc/4.0/). Use for noncommercial academic analysis. Local filtering removes unrelated classes, known domains, duplicates and conflicting keys. Never click, resolve or fetch dataset URLs.

Place the official urls_without_dns.parquet under ML/datasets/external. The external data is evaluation-only. The card lists url, first_seen and label. Inspect the actual file before choosing the documented phishing label. Use the following from the project root after restoring package access.

```powershell
.\env\Scripts\python.exe -m pip install pyarrow
.\env\Scripts\python.exe -m ML.external_evaluation --inspect
.\env\Scripts\python.exe -m ML.external_evaluation --benign benign --phishing phishing
```

If the actual file uses the abbreviated class phish, use that verified spelling. Do not map unrelated labels to phishing. The evaluator records the file hash, thresholds and preprocessing before scoring all seven fixed configurations. It saves inspection.json and external_metrics.csv under ML/models/v32/external. Timestamp ranges describe eligible pre-deduplication records. The whole filtered benchmark is reserved for evaluation. It is not a temporal train/test experiment. No model selection is permitted on this holdout. Large files require local SQLite staging space and memory for scores. Rerun ML.evidence to add the internal/external comparison after a successful evaluation.
