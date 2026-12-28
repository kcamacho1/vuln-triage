# Vulnerability Triage Lab v2

Defensive vulnerability intelligence and remediation workflow. **[Live browser demo](https://kcamacho1.github.io/vuln-triage/)**.

## What is implemented

| Phase | Implementation |
|---|---|
| 2 | Local-server NVD API v2 and CISA KEV catalog lookup; TTL cache, pacing, explicit unknown values; offline NVD/KEV JSON import |
| 3 | Explainable prioritization, persistent browser queue, downloadable remediation report, optional locally generated Ollama draft |
| 4 | Automated Python regression/security checks, JavaScript syntax verification in CI, browser scoring checks, input and response limits, fixed upstream URLs |

## Quick start
Python 3.10+; no third-party packages. Clone this repository, enter its directory, then:

```sh
python app.py
```

Open http://localhost:8101. The backend binds only to loopback and serves the same UI as GitHub Pages. Live NVD/CISA calls occur only after you request a CVE. For NVD, the optional `NVD_API_KEY` environment variable is read server-side; never commit or paste keys into the browser. The NVD request uses the documented `cveIds` parameter, and CISA's KEV JSON feed is checked independently. A failed KEV fetch is not treated as a negative listing; if the NVD record itself includes a CISA date, that is identified as evidence. Missing CVSS remains unknown. CVE membership does not establish that your asset is affected.

To use the public demo, open the link above or `index.html`. The public demo can import downloaded official NVD and KEV JSON data; no backend is hosted there. The demo queue persists only within the current browser origin. The local server is required for on-demand network lookups and Ollama integration.

Optional AI: install Ollama separately and run an installed local model (for example, `ollama pull llama3.2` if suitable for your computer). Enter the model name in the analyst workspace and click Generate local AI summary. The server calls only the fixed loopback Ollama endpoint; do not expose the server externally. AI output is a draft, not a verified recommendation.

## Design
- CVSS base × 4 + exposure (0/10/20) + criticality (0/10/20) + exploitation signal (0/20), custom score 0–100.
- Explicit source, retrieval timestamp, CVSS version, KEV uncertainty, and source links.
- Reports summarize score, source evidence, validation, ownership, remediation and verification. No scanning or exploitation.
- Input validation, conservative rate pacing, request size limits, browser text-only rendering, spreadsheet formula neutralization, bounded in-memory caching and loopback-only API.

## Verify
```sh
python app.py --test
```
9 Python tests cover scoring, malformed CVEs, missing CVSS/KEV values, cached mocked lookup, model name allowlist, HTTP limits/headers and source exposure. GitHub Actions runs these and JavaScript syntax verification for pushes and pull requests. The public demo also has browser scoring checks. Real NVD/CISA requests require internet; local LLM generation needs a running model. Mocked and offline tests are not evidence of a live upstream integration test.

## Sources
- [NVD vulnerability API](https://nvd.nist.gov/developers/vulnerabilities)
- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [Ollama generate API](https://docs.ollama.com/api/generate)

Educational portfolio lab, not a validated CVSS implementation or production security tool. Do not enter secrets or confidential assets.
