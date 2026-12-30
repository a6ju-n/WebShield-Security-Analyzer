"""Offline fallback and opt-in local Ollama explanation of verified findings."""
import os
import requests


def explain_scan(result):
    # Only fixed check names/status and numeric score; never raw website text, URL or headers.
    allowed = {"pass", "warn", "fail"}
    findings = [f"{c.get('name', 'Check')}: {c['status']}"
                for c in result.get("checks", []) if c.get("status") in allowed]
    fallback = "Review failed and warning checks first. Follow the listed recommendations. A passive assessment cannot prove a site is secure."
    if os.getenv("WEBSHIELD_OLLAMA_ENABLED", "0") != "1":
        return {"method": "predefined", "text": fallback}
    model = os.getenv("WEBSHIELD_OLLAMA_MODEL", "llama3.2:1b")
    prompt = ("Explain these deterministic security findings in plain language in 100 words or fewer. "
              "Do not change the score, invent findings, browse or execute tools. "
              "Explain only the supplied check statuses.\n" + "\n".join(findings))
    try:
        with requests.Session() as client:
            client.trust_env = False  # no external proxy for the local endpoint
            response = client.post("http://127.0.0.1:11434/api/generate",
                                   json={"model": model, "prompt": prompt, "stream": False,
                                         "options": {"num_predict": 200}},
                                   allow_redirects=False, timeout=min(60, max(1, float(os.getenv("WEBSHIELD_OLLAMA_TIMEOUT", "15")))))
            if response.status_code != 200:
                raise ValueError("Ollama unavailable")
            response.raise_for_status()
            text = response.json().get("response", "").strip()
            if text:
                return {"method": "local Ollama", "text": text[:4000]}
    except (requests.RequestException, ValueError, AttributeError):
        pass
    return {"method": "predefined (Ollama unavailable)", "text": fallback}
