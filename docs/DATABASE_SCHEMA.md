# SQLite schema

The connection helper enables foreign keys, commits successful operations and closes connections. Schema upgrades use an immediate transaction. Backups are created with the SQLite backup API before upgrades. Review integrity with PRAGMA integrity_check and PRAGMA foreign_key_check.

```mermaid
erDiagram
    USERS ||--o{ SCANS : owns
    USERS o|--o{ FEEDBACK : reviews
    USERS o|--o{ ACTIVITY_LOGS : performs
    USERS o|--o{ DOMAIN_RULES : maintains
    USERS o|--o{ RETRAINING_HISTORY : authorizes
    MODEL_VERSIONS ||--o{ RETRAINING_HISTORY : records
```

| Relation | Keys and purpose |
|---|---|
| users | id, unique username, hash, phone, expiry, role and disabled flag |
| scans | id, user_id, redacted URLs on new records, summary and JSON report snapshot |
| feedback | id, unique URL and proposed_label pair, status, reviewer and UTC timestamps |
| domain_rules | host primary key, policy, reviewer, update time |
| activity_logs | id, actor, action, UTC date |
| model_versions | name primary key, validation summary, state, candidate digest |
| retraining_history | id, version, action, actor, UTC date |

An approved feedback row is the verified queue. A second table would duplicate its state. Conflicting normalized labels are excluded by the training filter. Indexes cover owner history, scan creation, feedback status and the single active version. The JSON snapshot intentionally preserves the assessment as recorded. Public predictions are transient. Legacy scans remain unchanged.
