# SOC Login Monitor

A beginner-friendly Python SOC portfolio project that detects failed SSH login attempts from Linux authentication logs and displays them in a dashboard.

## Features
- Parses `Failed password` events from `auth.log`
- Extracts username and source IP address
- Exports `results/suspicious_events.csv`
- Displays failed attempts by IP and username
- Provides a searchable event table and CSV download
- Adds a simple severity label based on total attempts per IP

## Setup

Python 3.9+ is recommended.

```bash
python -m venv .venv
source .venv/bin/activate       # macOS/Linux
# .venv\Scripts\activate        # Windows

pip install -r requirements.txt
```

Put your authorized lab's authentication log at:

```text
data/auth.log
```

Generate the report:

```bash
python main.py
```

Start the dashboard:

```bash
streamlit run app.py
```

Streamlit will print a local URL, usually `http://localhost:8501`.

## CSV format
The dashboard expects these columns:

- `username`
- `ip_address`
- `event`

## Severity logic
This demo labels an IP:
- Low: 1–4 failed attempts
- Medium: 5–9 failed attempts
- High: 10+ failed attempts

These are example thresholds, not universal SOC standards. The current parser does not preserve timestamps, so it cannot reliably detect five-minute brute-force bursts. Add timestamps to the parser before making time-window detections.

## Safety
Use logs from systems you own or are authorized to investigate. A failed login count is an indicator for investigation, not proof of malicious activity. The dashboard does not block or otherwise interact with source IPs.
