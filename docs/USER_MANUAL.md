# Using WebShield

1. Paste a URL on the homepage. Review model risk and rule indicators. A low score cannot establish safety. Expand the feedback form to correct a result. Confirm the redacted URL and proposed label before submitting.
2. Register with a username, telephone number and matching password. Sign in and confirm permission before requesting an assessment. Registration lookup is optional and sends the parent domain outside the app.
3. Review the deterministic score, evidence, redirects and recommendations. Select Explain findings for optional local guidance. Download PDF or JSON. Use History to filter, revisit or delete your records.
4. A local operator grants an existing permanent account administrator access using the command in README.md. Administrators can suspend regular accounts, maintain exact-host policies, review submissions, and remove old activity logs.

## Reviewed updates

```mermaid
flowchart TD
  Feedback --> Pending --> Review{Administrator decision}
  Review -->|Reject| Rejected
  Review -->|Approve| Queue[Verified queue]
  Queue --> Filter[Training domains only and both labels]
  Filter --> CLI[Local train-candidate command]
  CLI --> Gate{Validation gate}
  Gate -->|Fail| Archive[Rejected candidate]
  Gate -->|Pass| Approval[Separate administrator approval]
  Approval --> Active
  Active --> Rollback[Previous validated version]
```

Run `python -m flask --app app train-candidate` locally after reviewing the queue. Only new normalized URLs on original training domains qualify. Unknown, evaluation, already-seen and conflicting keys are excluded. Both classes are required. This conservative choice excludes new domains until a separate leakage review exists. Every candidate starts from the original text estimator and uses eligible approved rows for one update. The forest and threshold stay fixed. Validation FPR must be at most 5% and recall and F1 must match or beat the original. Approval is a separate action under Admin. No candidate has been trained on real feedback yet.
