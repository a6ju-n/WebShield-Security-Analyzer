# Project status · 30 December 2026

## Verified checklist

- [x] A. Audited 745,620 rows. Labels and sources match the saved assignments. Found 312,779 distinct registered-domain groups with zero cross-split overlap. All seven configurations loaded. The V3.1 diagnostics and 128 validation examples replayed successfully.
- [ ] B. Offline evaluator and synthetic pipeline test complete. Real external evaluation requires PyArrow and Deep Instinct's urls_without_dns.parquet. Local DNS failed for Hugging Face and PyPI. No external result is claimed.
- [x] C. Validation compared 152 configurations across eight pairings. The original V3.1 configuration won. No additional baseline training was required.
- [x] D. Froze the V3.2 evaluation manifest and tested the selected V3.1 model once. Both the artifact and manifest checksums match. See ML/models/production. This folder is an experiment archive, with no deployment implied.
- [x] E. Generated 21 PNGs at 300 DPI and aggregate CSVs under ML/graphs/final. The external comparison is conditional on real results.
- [x] F–G. Public text-only inference defaults to the experimental hybrid. Rule results remain separate. Missing artifacts trigger a labelled fallback. Startup preloads the model when running app.py. Existing dashboard and history filters retained.
- [x] H–I. Local administration, domain policies, account suspension, logs, feedback review, role checks, backups and migrations added. Preserved 1 account and 6 scans. SQLite integrity and foreign keys checked.
- [ ] J. Local candidate workflow implemented. No real approved feedback training run or production switch was performed. Tests exercise exclusions, validation gates and rollback.
- [ ] K. Local Ollama integration and predefined fallback implemented. Installed manifests included llama3.2:1b and qwen2.5:7b. The local service was unreachable. No live generation verified.
- [x] L. ReportLab PDF generation, guidance and report ownership tested. JSON retained.
- [ ] M–N. 25 automated tests passed. Live authorized-site timing, browser/mobile layout, end-to-end candidate training and real Parquet parsing remain unverified.
- [x] O–P. Documentation, environment reference and Git exclusions updated. No commit, push, publication or deployment.

## Resume

Read docs/DATASET_DESCRIPTION.md before independent evaluation. Keep validation, internal test and external evidence distinct. Avoid retuning on held-out results. Review docs/FUTURE_ENHANCEMENTS.md before deployment.
