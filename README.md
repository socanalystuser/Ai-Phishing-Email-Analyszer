# AI Phishing Email Analyzer

A local-first training project for SOC Analyst L1 practice. It combines transparent Python rules with a locally running Ollama model that explains the evidence in plain English.

## Features

- Streamlit web dashboard
- Sender-field syntax check (not sender authentication)
- URL extraction without opening or fetching URLs
- Keyword and urgency indicators
- URL indicators: IP address, HTTP, shortener, punycode, unusual subdomain depth
- Heuristic score from 0 to 100: Low (0–29), Medium (30–59), High (60–100)
- Local Ollama explanation
- JSON report download
- Safe synthetic sample emails and unit tests

## Requirements

- Windows 10/11
- Python 3.11 or 3.12
- Ollama for Windows: https://ollama.com/download
- A model such as `llama3.2` (download size depends on the model variant)

## Windows setup (PowerShell)

Open PowerShell in this folder:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks virtual-environment activation, run this for the current terminal only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Install Ollama from https://ollama.com/download, then open a new PowerShell terminal:

```powershell
ollama --version
ollama pull llama3.2
ollama list
```

Ollama normally runs as a background app on Windows. If it is not running, start it:

```powershell
ollama serve
```

Check the local API (does not contact an external site):

```powershell
Invoke-RestMethod http://127.0.0.1:11434/api/tags
```

If you install a different model, set the model name before launching the app:

```powershell
$env:OLLAMA_MODEL = "llama3.2"
```

## Run the app

From the project folder, with the virtual environment active:

```powershell
python -m streamlit run app.py
```

Streamlit prints a local address, normally `http://localhost:8501`. Open it in your browser.

## Test the Python rules

```powershell
python -m unittest discover -s tests -v
```

## How the risk score works

The score adds configured indicator weights and caps the total at 100. The score is a triage heuristic, not a probability of phishing and not proof of safety. Tune the weights only after testing against a labeled dataset.

## Safe workflow

1. Use the built-in synthetic samples first.
2. Do not click extracted URLs or paste them into a browser.
3. Do not paste real customer or confidential emails into the lab.
4. Verify the sender using full email headers and SPF/DKIM/DMARC results in a real investigation.
5. Escalate suspicious messages according to your organization's incident-response procedure.
6. Treat AI output as an explanation aid; review the original evidence.

## Troubleshooting

- `ollama` is not recognized: install Ollama, reopen PowerShell, and check that it is on PATH.
- Connection refused at `127.0.0.1:11434`: start the Ollama desktop app or run `ollama serve`.
- Model not found: run `ollama pull llama3.2` and check `ollama list`.
- PowerShell activation error: use the current-terminal execution-policy command shown above.
- Slow explanation: use a smaller model supported by your machine and set `OLLAMA_MODEL` accordingly.

## Project structure

```text
ai_phishing_email_analyzer/
├── app.py
├── analyzer.py
├── ollama_client.py
├── requirements.txt
├── README.md
├── .gitignore
├── samples/
│   ├── sample_phishing.txt
│   └── sample_legitimate.txt
└── tests/
    └── test_analyzer.py
```

## Limitations

- No URL reputation lookup, DNS lookup, sandboxing, attachment scanning, or email-header authentication.
- Sender syntax checks do not validate the actual sender.
- Keyword rules can produce false positives and miss sophisticated phishing.
- AI explanations may be inaccurate; do not use them as the sole basis for a security decision.
