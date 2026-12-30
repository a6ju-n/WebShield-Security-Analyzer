# Routes

| Method and path | Access and behavior |
|---|---|
| GET / | Public homepage and CSRF-protected feedback form |
| POST /api/phishing-check | Public JSON with a string url. Text-only, no writes. Returns rule score, level, indicators, model_score, classification, method, model_version, fallback, processing_ms and domain_policy |
| POST /feedback | Public form with url, label 0 or 1, consent=1 and CSRF |
| GET or POST /register, /login | Validated account forms |
| POST /logout | Ends member session |
| GET or POST /domain | Optional parent-domain registration lookup |
| GET or POST /scan | Member form with url, consent=1 and optional rdap=1 |
| GET /dashboard, /history | Owner summary and filters q, risk |
| GET /report/{id}, /report/{id}/download, /report/{id}/pdf | Owner HTML, JSON and PDF |
| POST /report/{id}/explain | Owner guidance saved in report |
| POST /history/{id}/delete, /history/clear | Owner deletion |
| GET or POST /admin | Administrator overview and actions enable, disable, allow, block, remove, activate or purge |
| GET /admin/feedback | Paged review queue |
| POST /admin/feedback/{id} | Pending item decision approved or rejected |

All state changes require a CSRF token. The public read-only prediction API accepts JSON without a token. Invalid inputs return 400 or a form error, unauthorized roles 403, missing or foreign reports 404 and rate limits 429. Anonymous protected pages redirect to login. The model score uses a 0–100 display scale. Its threshold field uses the raw 0–1 scale. The older score and level fields describe rule indicators.

Use model_flagged for the model decision. It is true or false before score rounding and null when ML is unavailable. The hostname field identifies the parsed destination without credentials. Rule level and score remain separate for older clients. The homepage shows a single headline and expands rule details separately. A review warning can reflect a local block policy or rule concern below the model cutoff.
