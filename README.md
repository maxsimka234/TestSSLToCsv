# TestSSL to CSV & HTML Parser

A minimalist Python script to parse `testssl.sh` text output into structured CSV data and a visual HTML report.

## Features
- **No dependencies**: Works with pure Python 3.
- **Fast**: Optimized for large `testssl.txt` files.
- **CSV Output**: Generates separate files for SSL/TLS versions and vulnerabilities.
- **HTML Report**: Provides a clean visual summary of all findings.

## Usage
1. Place your `testssl.txt` output file in the same directory as the script.
2. Run the parser:
   ```bash
   python3 parser.py
   ```

## Output Files
- `ssl_versions.csv`: List of hosts with vulnerable SSL/TLS versions.
- `vulnerabilities.csv`: Detailed list of identified security vulnerabilities.
- `report.html`: Visual assessment report.
