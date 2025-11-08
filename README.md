# Web Server Log Analysis

A Python-based data engineering project that analyzes web server access logs to detect security threats and traffic patterns.

## Features
- Parses Apache/Nginx access logs
- Detects brute force attacks (wp-login.php attempts)
- Identifies vulnerability scanners (404 patterns)
- Analyzes traffic patterns and top visitors

## Technologies
- Python 3.x
- pandas (data processing)
- Regular expressions (log parsing)

## Installation

1. Clone the repository
2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

Run analysis on log files:
```bash
python analyze_logs.py anonymized-logs
```

## Sample Output
- Top 10 most frequent IP addresses
- Brute force attack attempts
- Vulnerability scanning activity

## Project Structure
- `analyze_logs.py` - Main analysis script
- `anonymize_logs.py` - Data anonymization utility
- `anonymized-logs/` - Sample anonymized log data

## Key Findings
Based on analysis of 10,970 log records over 8 days:
- Detected 134 brute force login attempts from a single IP
- Identified 267 vulnerability scanning attempts
- Most active IP generated 1,288 requests
