# Requirements traceability

| Requirement | Implementation | Evidence |
|---|---|---|
| Public local classification, scores and indicators | app.py, ML/inference.py, ML/prediction_service.py, static/js/script.js | test_access, test_ml, frozen_results.csv |
| Consent and isolated history | forms.py, app.py, database/db.py | test_access, test_extensions |
| Passive transport, TLS and headers | scanner/security_checks.py | Mocked private redirect and configuration test. Live timing outstanding |
| Guidance and export | scanner/explanations.py, scanner/pdf_report.py | PDF and fallback tested, live Ollama pending |
| Admin accounts, host policies and logs | database/governance.py, templates/admin.html | Governance and permission tests |
| Feedback, candidate gate and version history | database/db.py, ML/retraining.py | Conflict, exclusion and rollback tests. Real training pending |
| Reproducibility and partition isolation | ML/audit.py, ML/selection.py | Manifest and internal_test.json |
| External benchmark | ML/external_evaluation.py | Synthetic test, independent run pending |
| Privacy, resilience and latency | scanner/privacy.py, scanner/rate_limit.py, ML/prediction_service.py | Redaction, fallback and timing checks |
| Mobile and deployment readiness | Existing responsive CSS plus review controls | Manual browser verification pending |

```mermaid
flowchart LR
  Visitor --> Check[Classify URL]
  Visitor --> Feedback[Report mistake]
  Member --> Check
  Member --> Assess[Authorized assessment]
  Member --> Export[Review and export own reports]
  Admin --> Moderate[Review evidence and manage access]
  Admin --> Switch[Approve or roll back models]
```

This mapping describes implementation evidence. It makes no claim of interviews or questionnaires.
