# CyberLog Analyzer

A log analysis and threat-indicator detection system built with **Flex, C, Python, Flask, and SQLite**, featuring automated security-event detection, incident management, and a web-based dashboard.

## Project Status

**Verification status:** Full system integration has not yet been verified.

The scanner, database, API, and integration components have not yet been executed together. However, the Python parsing, event-processing, detection, and reporting tests pass independently without requiring those components.

Full end-to-end verification remains pending.

## Features

- Log file uploading and analysis.
- Flex/C-based lexical scanning.
- Token extraction and visualization.
- Security event parsing and classification.
- Eight configurable threat-detection rules.
- IP address summaries and threat indicators.
- Incident management with investigation notes.
- Event searching and filtering.
- CSV, TXT, and PDF report generation.
- Configurable detection thresholds.
- Web-based security monitoring dashboard.
- SQLite database integration.

## Technologies Used

| Technology | Purpose |
|---|---|
| C | Core scanner implementation |
| Flex | Lexical analysis |
| Python | Log processing and detection |
| Flask | Backend web framework |
| SQLite | Database management |
| HTML/CSS/JavaScript | Web dashboard |
| Make | Build and execution automation |

## Requirements

- GCC
- GNU Make
- Flex
- Python 3.9+
- pip

## Installation and Quick Start

**Ubuntu, Debian, or WSL**

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/CyberLog-Analyzer.git
cd CyberLog-Analyzer
```

Run the setup and test script:

```bash
bash scripts/setup_and_test.sh
```

Start the application:

```bash
make run
```

Open the dashboard:

```text
http://127.0.0.1:5000
```

**Other Linux distributions**

Install GCC, Make, and Flex using your distribution's package manager.

Create and activate a Python virtual environment, then install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
```

Run tests and start the application:

```bash
make test
make run
```

## How to Use

1. Open the web dashboard.
2. Navigate to the Logs section.
3. Upload a sample log file from `sample_logs/`.
4. Start the analysis process.
5. Review extracted tokens, detected events, and threat indicators.
6. Investigate generated incidents and add investigation notes.
7. Generate reports in CSV, TXT, or PDF formats.

**Brute-force detection example:**

Try `synthetic_bruteforce.log`, a synthetic test file designed to trigger detection rules R1 and R2.

**Important:** Set `log_year` in Settings before analyzing syslog files from a different year.

## Documentation

| Document | Description |
|---|---|
| `docs/DESIGN.md` | System architecture, data formats, and database design |
| `docs/API.md` | API endpoints and descriptions |
| `docs/CyberLog_Analyzer_Report.docx` | Academic project report |
| `docs/SECURITY.md` | Security review and known limitations |

## Testing

Run the available test suite:

```bash
make test
```

The setup script also provides an automated setup and testing workflow:

```bash
bash scripts/setup_and_test.sh
```

Test results should be evaluated separately for individual components and full system integration. Do not consider the application fully verified until the scanner, database, API, and dashboard have been tested together.

## Sample Data

The project includes synthetic log files in `sample_logs/` for testing log parsing, security-event detection, and incident generation.

These samples are intended for controlled testing and demonstration purposes.

## Security Notice

This project is intended for educational purposes, security monitoring demonstrations, and log-analysis practice. Detection results should be reviewed before treating them as confirmed security incidents.