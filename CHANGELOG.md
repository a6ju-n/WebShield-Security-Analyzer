# Changes · 30 December 2026

## Added

- ML/__init__.py, audit.py, inference.py, prediction_service.py, external_evaluation.py, selection.py, research_figures.py, evidence.py and retraining.py in ML. Historical experiment files retained.
- ML/models/production/manifest.json and internal_test.json, plus a local validation cache excluded from Git. New aggregate tables and figures in ML/graphs/final.
- database/governance.py, scanner/explanations.py, scanner/pdf_report.py, scanner/privacy.py and scanner/rate_limit.py.
- templates/admin.html and templates/admin_feedback.html, test_extensions.py, test_ml.py, pytest.ini, .env.example, README.md, PROJECT_STATUS.md, CHANGELOG.md and the 13 guides under docs.

## Updated

- app.py, database/db.py, scanner/security_checks.py, scanner/domain.py, static/js/script.js and static/css/style.css.
- templates/base.html, index.html, report.html and scan.html in templates.
- requirements.txt and .gitignore. The existing ML folder was untracked before this work. Git status includes prior research files too.
- SQLite received additive migrations and timestamped private backups. ReportLab and chardet were copied from the same installed Python 3.14 distribution into the local virtual environment. PyArrow remains unavailable.
