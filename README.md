# VORTEX

AI-assisted antivirus and endpoint security research project.

VORTEX combines local file analysis, SHA-256 fingerprints, explainable heuristics, optional YARA signatures, an optional trained Random Forest classifier, a persistent Windows user-session directory monitor, quarantine, scan history, and a FastAPI interface.

## Features

- Upload-based file analysis
- Local file and directory scanning
- Suspicious extension, double-extension, PE and entropy indicators
- EICAR antivirus test-string detection
- YARA rule scanning from the rules directory
- Optional PE feature-based Random Forest inference
- Persistent Windows logon task for directory monitoring
- Opt-in automatic quarantine with a configurable risk threshold
- SQLite scan history and quarantine vault
- Streamlit dashboard and FastAPI endpoints

## Run locally

Python 3.9 or newer is recommended.

    python -m venv .venv

Windows PowerShell:

    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    streamlit run app.py

Start the API separately:

    uvicorn api:app --host 127.0.0.1 --port 8000

## Windows background protection

Install dependencies in the Python environment you intend to use, then run PowerShell from the repository root:

    Set-ExecutionPolicy -Scope Process Bypass
    .\scripts\install_windows_protection.ps1

The installer registers a Scheduled Task for the current Windows user and starts a directory monitor for the user's Downloads folder at logon. The monitor runs in the user session; it is not a Windows kernel driver, a system service, or a replacement for Microsoft Defender. To remove it:

    .\scripts\uninstall_windows_protection.ps1

The agent logs detections to the local SQLite database. Automatic quarantine is disabled by default. To enable it manually, run:

    python -m vortex.agent --watch "$env:USERPROFILE\Downloads" --auto-quarantine --threshold 90

Review detections before enabling automatic quarantine. False positives can disrupt normal work.

## Train the machine-learning model

No trained model is shipped because no validated labelled dataset was supplied. The inference path remains inactive until a model is trained and saved to models/vortex_rf.joblib.

Prepare a CSV with these columns:

    file_size,entropy,is_pe,section_count,import_count,export_count,resource_count,has_debug,has_tls,suspicious_import_count,label

Use label 0 for benign and 1 for malicious. The feature columns must be computed with the same VORTEX feature extractor. Train with:

    python train_model.py --dataset datasets/your_features.csv

The training script uses a stratified holdout split and prints classification metrics and ROC-AUC. Use a legally obtained, appropriately licensed dataset, keep malicious samples safely isolated, and evaluate false-positive and false-negative rates on representative held-out samples. Do not commit malware binaries or sensitive samples.

## YARA rules

Rules in the rules directory are loaded when yara-python is installed. The included rules are demonstration indicators, not a comprehensive malware signature database. Maintain and validate rules before operational use.

## Streamlit deployment

Create a Streamlit Community Cloud app from this repository and set the main file to app.py. A hosted Streamlit app cannot monitor the visitor's Windows filesystem. Install the local Windows agent separately for endpoint directory monitoring.

## Detection limitations

VORTEX is an educational prototype, not a certified antivirus product. Heuristics can produce false positives and false negatives. ML quality depends on the provenance, representativeness, and validation of the training data. The Windows agent monitors selected directories only and does not provide kernel-level prevention, process blocking, network inspection, exploit protection, or automatic signature updates. Keep Microsoft Defender or another reputable endpoint protection product enabled.

## Windows desktop security control centre

Launch the desktop control centre from the repository root after installing requirements:

    .venv\Scripts\Activate.ps1
    python desktop_app.py

The desktop interface can start and stop the local directory monitor, choose a folder, display detections, and optionally enable automatic quarantine after a confirmation prompt. The update checker reads the latest GitHub Release metadata; it does not download or install updates automatically. Create a GitHub Release to publish a version for the checker to find.

You can also launch it with:

    .\scripts\start_vortex_desktop.ps1

Desktop notifications are best-effort Windows message alerts. The desktop control centre and background agent run on the local Windows machine; they are not hosted by Streamlit. The monitor remains limited to the selected directory and does not provide kernel-level or system-wide protection.
