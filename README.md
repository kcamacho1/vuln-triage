# Vulnerability Triage Lab
An offline-first vulnerability prioritization MVP with an optional local LLM for analyst summaries. Built for a defensive security portfolio using fictional advisories.

## Run
Open `index.html` in a modern browser, or run `python -m http.server 8000` here and visit http://localhost:8000. No dependencies for the baseline demo.

For optional AI: install Ollama separately, run a local model (for example `llama3.2` if available), and configure Ollama to allow the local web server origin. Enter its installed model name. The app requests only localhost; AI is optional and does not change the score. Do not enter sensitive data.

## Features
- Add fictional advisories using CVSS base, exposure, asset criticality and reported exploitation.
- Transparent custom prioritization rubric; not a registered CVSS score.
- Inspect contributing factors and defensive next steps.
- Export spreadsheet-safe CSV; optional locally generated analyst summary.

## Validation
Example LAB-001 scores 99 (Critical). LAB-003 scores 21 (Low). Maximum score is 100. Refresh resets sample data. This is a learning prototype, not an authoritative risk engine. Verify AI output with official advisories.
