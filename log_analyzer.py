import argparse
import csv
import html
import ipaddress
import json
import re

from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path


# =========================================================
# PYTHON LOG ANALYZER
# Version: 1.0
# Description: Analyze Nginx and application logs.
# =========================================================

TOOL_NAME = "Python Log Analyzer"
VERSION = "1.0"

HTTP_ERROR_CODES = (401, 403, 404, 500)


# Nginx Combined Access Log format:
# IP - - [timestamp] "METHOD /path HTTP/1.1" STATUS SIZE ...

NGINX_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3}|-)\s+'
    r'(?P<size>\d+|-)(?:\s+.*)?$'
)

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

STATUS_PATTERN = re.compile(
    r'(?<!\d)(?P<status>[1-5]\d{2})(?!\d)'
)

LEVEL_PATTERN = re.compile(
    r'\b(ERROR|CRITICAL|FATAL)\b',
    re.IGNORECASE
)

IP_PATTERN = re.compile(
    r'(?<![\w.])'
    r'(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|'
    r'[0-9a-fA-F:]{3,39})'
    r'(?![\w.])'
)


def validate_ip(value):
    """Validate an IPv4 or IPv6 address."""

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def extract_ip(line):
    """Extract the first valid IP address from a log line."""

    for match in IP_PATTERN.finditer(line):
        candidate = validate_ip(match.group("ip"))

        if candidate:
            return candidate

    return None


def parse_timestamp(value):
    """Parse Nginx or ISO 8601 timestamps."""

    if not value:
        return None

    # Try the standard Nginx timestamp format.
    try:
        return datetime.strptime(
            value,
            TIMESTAMP_FORMAT
        )
    except ValueError:
        pass

    # Try the ISO 8601 timestamp format.
    try:
        normalized = value.strip().replace("Z", "+00:00")

        result = datetime.fromisoformat(normalized)

        # Assume UTC when the timestamp has no timezone.
        if result.tzinfo is None:
            result = result.replace(tzinfo=timezone.utc)

        return result

    except ValueError:
        return None


def parse_line(line):
    """
    Parse a log line.

    Returns:
        A dictionary containing the IP address, timestamp,
        HTTP status code, error flag, and log format.
        Returns None if the line cannot be parsed.
    """

    line = line.strip()

    if not line:
        return None

    # Try the Nginx Combined Access Log format first.
    match = NGINX_PATTERN.match(line)

    if match:
        ip = validate_ip(match.group("ip"))

        if not ip:
            return None

        status_text = match.group("status")

        status = (
            int(status_text)
            if status_text.isdigit()
            else None
        )

        timestamp = parse_timestamp(
            match.group("timestamp")
        )

        return {
            "ip": ip,
            "timestamp": timestamp,
            "status": status,
            "error": status is not None and status >= 400,
            "format": "nginx"
        }

    # Otherwise, try to interpret the line as an application log.
    ip = extract_ip(line)

    if not ip:
        return None

    status_match = STATUS_PATTERN.search(line)
    level_match = LEVEL_PATTERN.search(line)

    status = (
        int(status_match.group("status"))
        if status_match
        else None
    )

    # Extract an ISO 8601 timestamp from the beginning.
    timestamp = None

    iso_match = re.match(
        r'^\[?(?P<timestamp>'
        r'\d{4}-\d{2}-\d{2}[T ]'
        r'\d{2}:\d{2}:\d{2}'
        r'(?:\.\d+)?'
        r'(?:Z|[+-]\d{2}:\d{2})?'
        r')\]?',
        line
    )

    if iso_match:
        timestamp = parse_timestamp(
            iso_match.group("timestamp")
        )

    is_error = (
        (status is not None and status >= 400)
        or level_match is not None
    )

    return {
        "ip": ip,
        "timestamp": timestamp,
        "status": status,
        "error": is_error,
        "format": "application"
    }


def normalize_filter_datetime(value):
    """Normalize a command-line timestamp for filtering."""

    if not value:
        return None

    result = parse_timestamp(value)

    if result is None:
        raise ValueError(
            f"Invalid timestamp format: {value}"
        )

    # Assume UTC+03:00 when no timezone is provided.
    if result.tzinfo is None:
        result = result.replace(
            tzinfo=timezone(timedelta(hours=3))
        )

    return result


def analyze_log(log_path, start=None, end=None):
    """Analyze a log file and calculate statistics."""

    log_path = Path(log_path)

    if not log_path.is_file():
        raise FileNotFoundError(
            f"Log file not found: {log_path}"
        )

    if start and end and start > end:
        raise ValueError(
            "The start timestamp cannot be later than the end timestamp."
        )

    ip_stats = defaultdict(
        lambda: {
            "total_requests": 0,
            "errors": 0,
            "status_codes": Counter(),
            "http_errors": Counter(),
            "formats": Counter()
        }
    )

    total_lines = 0
    parsed_lines = 0
    ignored_lines = 0
    filtered_lines = 0
    total_errors = 0

    global_status_codes = Counter()
    global_http_errors = Counter()
    global_formats = Counter()

    with log_path.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line in file:
            total_lines += 1

            record = parse_line(line)

            if record is None:
                ignored_lines += 1
                continue

            timestamp = record["timestamp"]

            # Apply the time filter when requested.
            if start is not None or end is not None:

                # Lines without timestamps cannot be filtered.
                if timestamp is None:
                    filtered_lines += 1
                    continue

                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(
                        tzinfo=timezone.utc
                    )

                timestamp_utc = timestamp.astimezone(
                    timezone.utc
                )

                if start and timestamp_utc < start.astimezone(
                    timezone.utc
                ):
                    filtered_lines += 1
                    continue

                if end and timestamp_utc > end.astimezone(
                    timezone.utc
                ):
                    filtered_lines += 1
                    continue

            ip = record["ip"]
            status = record["status"]
            is_error = record["error"]
            log_format = record["format"]

            stats = ip_stats[ip]

            stats["total_requests"] += 1
            parsed_lines += 1

            stats["formats"][log_format] += 1
            global_formats[log_format] += 1

            if status is not None:
                code = str(status)

                stats["status_codes"][code] += 1
                global_status_codes[code] += 1

                if status in HTTP_ERROR_CODES:
                    stats["http_errors"][code] += 1
                    global_http_errors[code] += 1

            if is_error:
                stats["errors"] += 1
                total_errors += 1

    # Build the final per-IP statistics.
    ip_results = []

    for ip, stats in ip_stats.items():
        total = stats["total_requests"]
        errors = stats["errors"]

        error_rate = (
            errors / total * 100
            if total
            else 0.0
        )

        ip_results.append({
            "ip": ip,
            "total_requests": total,
            "errors": errors,
            "error_rate_percent": round(error_rate, 2),
            "status_codes": dict(stats["status_codes"]),
            "http_errors": {
                str(code): stats["http_errors"].get(str(code), 0)
                for code in HTTP_ERROR_CODES
            },
            "formats": dict(stats["formats"])
        })

    # Sort by error count, then by total request count.
    ip_results.sort(
        key=lambda item: (
            item["errors"],
            item["total_requests"]
        ),
        reverse=True
    )

    total_requests = sum(
        item["total_requests"]
        for item in ip_results
    )

    overall_error_rate = (
        total_errors / total_requests * 100
        if total_requests
        else 0.0
    )

    return {
        "metadata": {
            "tool": TOOL_NAME,
            "version": VERSION,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "source_file": log_path.name,
            "start_date": start.isoformat() if start else None,
            "end_date": end.isoformat() if end else None
        },
        "summary": {
            "total_lines": total_lines,
            "parsed_lines": parsed_lines,
            "ignored_lines": ignored_lines,
            "filtered_lines": filtered_lines,
            "unique_ips": len(ip_results),
            "total_requests": total_requests,
            "total_errors": total_errors,
            "overall_error_rate_percent": round(
                overall_error_rate,
                2
            ),
            "status_codes": dict(global_status_codes),
            "http_errors": {
                str(code): global_http_errors.get(str(code), 0)
                for code in HTTP_ERROR_CODES
            },
            "formats": dict(global_formats)
        },
        "ip_statistics": ip_results
    }


def save_json_report(report, output_path):
    """Save the analysis results as a JSON report."""

    output_path = Path(output_path)
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with output_path.open(
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    print(f"[+] JSON report saved: {output_path}")


def save_csv_report(report, output_path):
    """Export the per-IP statistics to a CSV file."""

    output_path = Path(output_path)
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    columns = [
        "ip",
        "total_requests",
        "errors",
        "error_rate_percent",
        "401",
        "403",
        "404",
        "500",
        "other_status_codes"
    ]

    # UTF-8 with BOM improves compatibility with Microsoft Excel.
    with output_path.open(
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=columns
        )

        writer.writeheader()

        for item in report["ip_statistics"]:
            status_codes = item["status_codes"]

            other_codes = {
                code: count
                for code, count in status_codes.items()
                if code not in {"401", "403", "404", "500"}
            }

            writer.writerow({
                "ip": item["ip"],
                "total_requests": item["total_requests"],
                "errors": item["errors"],
                "error_rate_percent": item[
                    "error_rate_percent"
                ],
                "401": status_codes.get("401", 0),
                "403": status_codes.get("403", 0),
                "404": status_codes.get("404", 0),
                "500": status_codes.get("500", 0),
                "other_status_codes": json.dumps(
                    other_codes,
                    ensure_ascii=False
                )
            })

    print(f"[+] CSV report saved: {output_path}")


def save_html_report(report, output_path):
    """Generate an HTML dashboard from the analysis results."""

    output_path = Path(output_path)
    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    summary = report["summary"]

    rows = []

    for item in report["ip_statistics"]:
        errors = item["http_errors"]

        rows.append(
            "<tr>"
            f"<td>{html.escape(item['ip'])}</td>"
            f"<td>{item['total_requests']}</td>"
            f"<td>{item['errors']}</td>"
            f"<td>{item['error_rate_percent']:.2f}%</td>"
            f"<td>{errors['401']}</td>"
            f"<td>{errors['403']}</td>"
            f"<td>{errors['404']}</td>"
            f"<td>{errors['500']}</td>"
            "</tr>"
        )

    table_rows = "\n".join(rows)

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Python Log Analyzer v2.0</title>

<style>
body {{
    font-family: Arial, sans-serif;
    max-width: 1200px;
    margin: 35px auto;
    padding: 0 20px;
    background: #f4f6f8;
    color: #222;
}}

h1, h2 {{
    color: #172b4d;
}}

.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 15px;
    margin: 25px 0;
}}

.card {{
    background: white;
    padding: 18px;
    border-radius: 8px;
    box-shadow: 0 2px 6px #00000012;
}}

.value {{
    font-size: 24px;
    font-weight: bold;
    margin-top: 10px;
}}

.table-container {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background: white;
}}

th, td {{
    padding: 12px;
    border-bottom: 1px solid #ddd;
    text-align: left;
}}

th {{
    background: #172b4d;
    color: white;
}}

tr:hover {{
    background: #eef3f8;
}}

footer {{
    margin-top: 25px;
    color: #666;
    font-size: 13px;
}}
</style>
</head>

<body>

<h1>Python Log Analyzer v2.0</h1>

<p>Source file: {html.escape(report['metadata']['source_file'])}</p>

<div class="cards">

<div class="card">
Total Requests
<div class="value">{summary['total_requests']}</div>
</div>

<div class="card">
Total Errors
<div class="value">{summary['total_errors']}</div>
</div>

<div class="card">
Overall Error Rate
<div class="value">{summary['overall_error_rate_percent']:.2f}%</div>
</div>

<div class="card">
Unique IP Addresses
<div class="value">{summary['unique_ips']}</div>
</div>

</div>

<h2>HTTP Error Distribution</h2>

<p>
401: {summary['http_errors']['401']} |
403: {summary['http_errors']['403']} |
404: {summary['http_errors']['404']} |
500: {summary['http_errors']['500']}
</p>

<h2>Per-IP Analysis</h2>

<div class="table-container">
<table>
<thead>
<tr>
<th>IP Address</th>
<th>Requests</th>
<th>Errors</th>
<th>Error Rate</th>
<th>401</th>
<th>403</th>
<th>404</th>
<th>500</th>
</tr>
</thead>

<tbody>
{table_rows}
</tbody>
</table>
</div>

<footer>
<p>Parsed lines: {summary['parsed_lines']}</p>
<p>Ignored lines: {summary['ignored_lines']}</p>
<p>Filtered lines: {summary['filtered_lines']}</p>
<p>Report generated at: {html.escape(report['metadata']['generated_at'])}</p>
<p>A high error rate alone does not prove malicious activity.</p>
</footer>

</body>
</html>
"""

    with output_path.open(
        "w",
        encoding="utf-8"
    ) as file:
        file.write(page)

    print(f"[+] HTML report saved: {output_path}")


def print_summary(report):
    """Print the analysis summary to the terminal."""

    summary = report["summary"]

    print("\n" + "=" * 75)
    print("                 PYTHON LOG ANALYZER v2.0")
    print("=" * 75)

    print(f"Total lines       : {summary['total_lines']}")
    print(f"Parsed lines      : {summary['parsed_lines']}")
    print(f"Ignored lines     : {summary['ignored_lines']}")
    print(f"Filtered lines    : {summary['filtered_lines']}")
    print(f"Total requests    : {summary['total_requests']}")
    print(f"Total errors      : {summary['total_errors']}")
    print(f"Unique IPs        : {summary['unique_ips']}")

    print(
        f"Overall error rate: "
        f"{summary['overall_error_rate_percent']:.2f}%"
    )

    print("\nHTTP Error Distribution")

    for code in HTTP_ERROR_CODES:
        print(
            f"HTTP {code}: "
            f"{summary['http_errors'][str(code)]}"
        )

    print("\nPer-IP Statistics")
    print("-" * 100)

    for item in report["ip_statistics"]:
        errors = item["http_errors"]

        print(
            f"{item['ip']:<39} "
            f"Requests: {item['total_requests']:<5} "
            f"Errors: {item['errors']:<5} "
            f"Rate: {item['error_rate_percent']:>6.2f}% "
            f"401:{errors['401']} "
            f"403:{errors['403']} "
            f"404:{errors['404']} "
            f"500:{errors['500']}"
        )

    print("=" * 75)


def main():
    """Parse command-line arguments and run the analyzer."""

    parser = argparse.ArgumentParser(
        description=(
            "Analyze Nginx and application logs and generate "
            "JSON, HTML, and CSV reports."
        )
    )

    parser.add_argument(
        "logfile",
        help="Path to the log file"
    )

    parser.add_argument(
        "--start",
        help=(
            "Start timestamp. "
            "Example: 2026-12-29T10:00:00+03:00"
        )
    )

    parser.add_argument(
        "--end",
        help=(
            "End timestamp. "
            "Example: 2026-12-29T18:00:00+03:00"
        )
    )

    parser.add_argument(
        "--json",
        default="reports/report.json",
        help="Path to the JSON report"
    )

    parser.add_argument(
        "--html",
        default="reports/report.html",
        help="Path to the HTML report"
    )

    parser.add_argument(
        "--csv",
        default="reports/report.csv",
        help="Path to the CSV report"
    )

    args = parser.parse_args()

    try:
        start = normalize_filter_datetime(args.start)
        end = normalize_filter_datetime(args.end)

        report = analyze_log(
            args.logfile,
            start=start,
            end=end
        )

        print_summary(report)

        save_json_report(report, args.json)
        save_html_report(report, args.html)
        save_csv_report(report, args.csv)

        print("\n[+] All reports generated successfully.")

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
        ValueError
    ) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
    