# Security and privacy

The homepage parses text only. The feedback form stores the URL without credentials, fragment or query after consent. Paths may still contain secrets. Remove private path values before submitting. New reports redact query, credentials and fragment from top-level and redirect URLs. Existing records and backups retain their original content. Protect the database, exports and backups locally.

Consent is required for a normal website GET and certificate inspection. Private and non-global addresses are denied by default. The transport uses the validated numeric address with the intended hostname for TLS, checks each redirect, and rejects credentials. TLS verification failures stop retrieval. Cookie attributes and cross-origin settings are observational and carry no extra score. A single response cannot establish complete coverage. The optional RDAP search sends a parent domain to an external registration service.

Passwords use Werkzeug hashing. Flask-WTF protects writes. Session cookies are HTTP-only and SameSite Lax. Secure cookies require HTTPS. Per-process limits use the direct client address. Use a trusted reverse proxy configuration and shared rate limits before any broader deployment. No administrator is provisioned automatically. Signed-in reports check account ownership. Do not enable private targets on a shared service.

The optional local Ollama endpoint receives check names and statuses, with proxy inheritance and redirects disabled. The text is educational and may be inaccurate. The deterministic score remains authoritative. Keep reviewed artifacts private and install only trusted model files. The activation digest detects changed candidate bytes. It does not establish trust in the machine or database.
