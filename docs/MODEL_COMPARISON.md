# Frozen model comparison

| Measure | Validation | Internal test |
|---|---:|---:|
| Rows | 115,955 | 111,578 |
| Accuracy | 90.15% | 89.83% |
| Precision | 83.37% | 80.89% |
| Recall | 75.51% | 78.52% |
| F1 | 79.25% | 79.69% |
| Specificity | 95.00% | 93.68% |
| Balanced accuracy | 85.26% | 86.10% |
| ROC-AUC | 0.944293 | 0.942009 |
| Average precision | 0.875010 | 0.881734 |
| MCC | 0.729583 | 0.729174 |
| FPR | 4.9997% | 6.3233% |
| FNR | 24.49% | 21.48% |
| Brier | 0.08286 | 0.08370 |
| TN / FP | 82,712 / 4,353 | 77,954 / 5,262 |
| FN / TP | 7,074 / 21,816 | 6,091 / 22,271 |

The model missed 6,091 phishing examples and flagged 5,262 legitimate examples. The internal false-positive rate exceeded the objective. The operating point was unchanged after testing. The research targets for accuracy, precision, recall, F1 and ROC-AUC were also missed on internal testing.

On the validation partition the two default classifiers disagreed at their individual 0.5 cutoffs on 12.92% of Kaggle and 16.74% of PhiUSIIL rows. Phishing shares were 17.36% and 42.33%, respectively. The shared-source subset had only three observations. Source composition may affect transfer. External performance remains unknown.

See ML/graphs/final/validation_pairs.csv for the grid, validation_comparison.csv for historical comparisons and frozen_results.csv for full-precision metrics. Figures show distinct partitions. Timing details are in TESTING_REPORT.md.
