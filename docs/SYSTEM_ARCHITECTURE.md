# Architecture and flows

Flask routes validate inputs, enforce authorization and render Jinja templates. The public path performs local prediction. The signed-in assessment path contacts the submitted website only after consent. SQLite holds user and review records. Model files stay on disk.

```mermaid
flowchart LR
  P[Public visitor] --> C[URL checker]
  C --> R[Rules and local hybrid]
  P --> F[Feedback form]
  U[Member] --> S[Consent and passive assessment]
  S --> T[Authorized website]
  S --> D[(Local SQLite)]
  U --> H[History and exports]
  H --> D
  H --> O[Optional local Ollama]
  F --> D
  A[Administrator] --> V[Review and model control]
  V --> D
```

## Public request sequence

```mermaid
sequenceDiagram
  participant Visitor
  participant Flask
  participant SQLite
  participant Predictor
  Visitor->>Flask: POST URL text
  Flask->>SQLite: Read active version and local policy
  Flask->>Predictor: Validated URL
  Predictor-->>Flask: Model score and rule evidence or fallback
  Flask-->>Visitor: Escaped result with method and timing
```

## Assessment data flow

```mermaid
flowchart TD
  Form --> Auth{Signed in and consented?}
  Auth -->|No| Stop[Reject request]
  Auth -->|Yes| Input[Validate URL and resolved addresses]
  Input --> Response[Authorized GET and TLS information]
  Response --> Score[Deterministic checks and score]
  Score --> Privacy[Remove URL secrets]
  Privacy --> Store[(Member report)]
  Store --> Export[Owner-only HTML, JSON and PDF]
```
