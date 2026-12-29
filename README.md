# Python Log Analyzer

A Python-based log analysis tool that analyzes Nginx access logs and application logs, tracks HTTP errors, calculates IP-based error rates, and generates reports in JSON, HTML, and CSV formats.

## Features

- **IP Analysis:** Track requests and errors for individual IP addresses.
- **HTTP Error Tracking:** Analyze HTTP 401, 403, 404, and 500 status codes.
- **Error Rate Calculation:** Calculate error percentages for individual IP addresses and overall traffic.
- **Timestamp Filtering:** Analyze log entries within a specified date and time range.
- **IP Ranking:** Sort IP addresses by error count.
- **Multiple Report Formats:** Export analysis results to JSON, HTML, and CSV.
- **HTML Dashboard:** View analysis results in a browser.
- **Application Log Support:** Parse supported application log formats.
- **IPv4 and IPv6 Validation:** Validate IP addresses before processing them.

## Project Structure

```text
Python-Log-Analyzer/
├── logs/
│   └── access.log
├── reports/
│   ├── report.csv
│   ├── report.html
│   └── report.json
├── log_analyzer.py
├── README.md
└── requirements.txt
```

## Requirements

- Python 3.10 or later
- No third-party dependencies

The project uses Python's standard library.

## Installation

Clone the repository:

```bash
git clone https://github.com/frxzenvoid/Python-Log-Analyzer.git
```

Navigate to the project directory:

```bash
cd Python-Log-Analyzer
```


## Usage

Place the log file you want to analyze inside the `logs/` directory.

Run the analyzer:

```bash
python log_analyzer.py logs/access.log
```

The program generates the following reports:

- `reports/report.json`
- `reports/report.html`
- `reports/report.csv`

## Timestamp Filtering

You can analyze logs within a specific time range using the `--start` and `--end` arguments.

Example:

```bash
python log_analyzer.py logs/access.log --start "2026-12-29T10:00:00+03:00" --end "2026-12-29T12:00:00+03:00"
```

Use ISO 8601 timestamps and specify a timezone when possible.

## Custom Report Paths

You can specify custom output paths for generated reports:

```bash
python log_analyzer.py logs/access.log --json reports/analysis.json --html reports/analysis.html --csv reports/analysis.csv
```

## Report Formats

| Format | Description |
|---|---|
| JSON | Structured data for further processing |
| HTML | A browser-readable dashboard with analysis results |
| CSV | Tabular data suitable for spreadsheet applications |

## HTTP Status Codes

The analyzer tracks these HTTP error codes individually:

| Status Code | Description |
|---|---|
| 401 | Unauthorized |
| 403 | Forbidden |
| 404 | Not Found |
| 500 | Internal Server Error |

Other HTTP status codes are also included in the general statistics.

## Security Notice

- Use only log files you are authorized to analyze.
- Do not publish sensitive production logs or personally identifiable information.
- A high error rate does not automatically indicate malicious activity.
- Results should be interpreted in the context of the application and its normal traffic.

## Disclaimer

This project is intended for educational purposes and authorized defensive security analysis.

## License

No license has been specified. Add a license file if you intend to define permissions for others to use, modify, or distribute this project.