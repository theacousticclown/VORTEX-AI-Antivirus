# VORTEX

AI-assisted antivirus and endpoint security research project.

VORTEX provides local file analysis, SHA-256 fingerprints, explainable heuristic scoring, optional real-time directory monitoring, a quarantine vault, scan history, and a FastAPI interface.

## Features

- Upload-based file analysis
- Local file and directory scanning
- Suspicious extension and double-extension heuristics
- PE header and high-entropy indicators
- EICAR test-string detection
- Quarantine and restore workflow
- Directory change monitoring
- SQLite scan history
- Streamlit dashboard and FastAPI endpoints

## Run locally

Python 3.9 or newer is recommended.

    python -m venv .venv

Windows:

    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    streamlit run app.py

Start the API separately:

    uvicorn api:app --host 127.0.0.1 --port 8000

## Streamlit deployment

Create a Streamlit Community Cloud app from this repository and set the main file to app.py.

## Detection limitations

VORTEX is an educational prototype, not a certified antivirus product. Its heuristic score is not a trained machine-learning model and cannot establish that a file is safe. The current implementation does not provide kernel-level protection, process blocking, network inspection, or automatic signature updates. Do not use it as your only security control.

Quarantine moves a selected file into the user's local VORTEX vault. Review a file before quarantine and restore it only when you trust it.
