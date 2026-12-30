# WebShield

Arjun Krishna · BCA final-year project · Local Flask and SQLite application

The public checker reads URL text locally using the V3.1 hybrid and separate rules. Signed-in users can request an authorized passive assessment, review their own history and download JSON or PDF. Administrators can review feedback, manage accounts and host policies, and switch validated versions.

## Run locally on Windows

From this repository in PowerShell, use the existing environment.

```powershell
.\env\Scripts\python.exe app.py
```

Open http://127.0.0.1:5000/ after startup. To grant administrator access to your own existing permanent username, use the local console. No default administrator password is provided.

```powershell
.\env\Scripts\python.exe -m flask --app app promote-admin YOUR_USERNAME
.\env\Scripts\python.exe -m unittest test_access test_ml test_extensions -v
```

See [installation](docs/INSTALLATION_GUIDE.md) for a clean checkout, optional settings and offline model dependencies. [Project status](PROJECT_STATUS.md) tracks limitations. [Research notes](docs/ML_RESEARCH.md) explain reproducibility and [model comparison](docs/MODEL_COMPARISON.md) separates the experiments.

## Research result

The frozen hybrid reached 89.83% accuracy and 78.52% phishing recall on 111,578 internal test rows. Its 6.32% false-positive rate exceeded the 5% validation target. Treat the output as experimental. DeepURLBench evaluation remains pending. Never open dataset URLs.

Run `python -m ML.audit` for a read-only replay. Historical training and diagnostic scripts can overwrite their outputs on import. Run them only in a separate workspace. Keep the original test results and manifest together. Data, model binaries, private reports and local credentials stay off Git.
