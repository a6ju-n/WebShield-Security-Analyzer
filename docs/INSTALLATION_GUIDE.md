# Installation and local operation

The verified environment uses Windows, Python 3.14.6 and scikit-learn 1.9.1. Use the existing env where possible. For a fresh checkout with package access, run the following in PowerShell.

```powershell
py -3.14 -m venv env
.\env\Scripts\python.exe -m pip install -r requirements.txt
.\env\Scripts\python.exe -m pip check
.\env\Scripts\python.exe app.py
```

The current local environment can run the app without PyArrow. PyArrow is needed for the external evaluator. The app reads process variables. Set them in PowerShell before launching. The example file is a reference. Choose a strong unique SECRET_KEY for persistent sessions. Without it a fresh secret is generated per process.

```powershell
$env:WEBSHIELD_EXPERIMENTAL_ML="1"
$env:WEBSHIELD_OLLAMA_ENABLED="1"
$env:WEBSHIELD_OLLAMA_MODEL="llama3.2:1b"
$env:WEBSHIELD_RDAP_ENABLED="0"
```

Use ollama list to verify the local service. Set the Ollama toggle to 0 to keep predefined guidance. Remote registration lookups also require the scan checkbox. Keep WEBSHIELD_ALLOW_PRIVATE at 0. Only enable secure cookies behind HTTPS.

Before starting after an update, retain a private SQLite backup. The app also makes timestamped backups when upgrading the existing schema. Stop the app before restoring a backup and preserve the current database separately.

For ML, restore the trusted files listed in the manifest under their original relative paths, including the V3.1 configuration. See ML_RESEARCH.md for reproduction. A checkout without binaries starts with rule fallback. The research tests require the original artifacts.
