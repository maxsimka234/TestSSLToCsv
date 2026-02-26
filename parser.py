import re
import csv
import os
import sys

def parse_testssl(file_path):
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    
    protocol_results = []
    vulnerability_results = []
    
    current_host = None
    section = None
    
    vuln_proto_patterns = [
        re.compile(r'^SSLv2$', re.I), re.compile(r'^SSLv3$', re.I),
        re.compile(r'^TLS 1$', re.I), re.compile(r'^TLS 1\.0$', re.I),
        re.compile(r'^TLS 1\.1$', re.I)
    ]
    
    with open(file_path, 'r', encoding='utf-8') as f:
        for line in f:
            clean_line = ansi_escape.sub('', line).rstrip()
            if not clean_line: continue
                
            if "Start " in clean_line and "-->>" in clean_line:
                match = re.search(r'-->> (.*?) <<--', clean_line)
                if match:
                    current_host = match.group(1).split(' ')[0]
                continue
            
            if not current_host: continue
                
            if "Testing protocols" in clean_line:
                section = "protocols"
                continue
            elif "Testing vulnerabilities" in clean_line:
                section = "vulnerabilities"
                continue
            elif any(s in clean_line for s in ["Testing cipher categories", "Testing server's cipher", "Running client simulations", "Done "]):
                if "Done " in clean_line:
                    current_host = None
                section = None
                continue
                
            if section == "protocols":
                parts = [p.strip() for p in re.split(r'\s{2,}', clean_line.strip()) if p.strip()]
                if len(parts) >= 2:
                    proto, status = parts[0], parts[1].lower()
                    if "offered" in status and "not" not in status:
                        if any(p.match(proto) for p in vuln_proto_patterns):
                            found = False
                            for res in protocol_results:
                                if res['Host'] == current_host:
                                    if proto not in res['Vulnerable_SSL_Versions']:
                                        res['Vulnerable_SSL_Versions'] += f", {proto}"
                                    found = True; break
                            if not found:
                                protocol_results.append({'Host': current_host, 'Vulnerable_SSL_Versions': proto})
                                
            elif section == "vulnerabilities":
                parts = [p.strip() for p in re.split(r'\s{2,}', clean_line.strip()) if p.strip()]
                if len(parts) >= 2:
                    vuln_name, status = parts[0], parts[1]
                    is_vuln = False
                    s_up = status.upper()
                    v_up = vuln_name.upper()
                    
                    # Strict vulnerability check
                    if ("VULNERABLE" in s_up or "NOT OK" in s_up or "VULNERABLE" in v_up) and ("NOT VULNERABLE" not in s_up):
                        is_vuln = True
                    
                    # SWEET32 special case: if asked, we check if it's actually a finding
                    if "SWEET32" in v_up and is_vuln:
                        is_vuln = True
                    elif "SWEET32" in v_up: # If not strictly vulnerable, maybe the user still wants it? 
                        # But prompt says "if there is vulnerability like SWEET 32".
                        # I'll stick to actual vulnerabilities.
                        pass
                        
                    if is_vuln:
                        vulnerability_results.append({'Host': current_host, 'Vulnerability_Name': vuln_name, 'Status': status})

    return protocol_results, vulnerability_results

def generate_csv(data, filename, fieldnames):
    with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for row in data:
            writer.writerow(row)

def generate_html(protocols, vulnerabilities, output_file):
    html_template = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TestSSL Scan Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --primary: #6366f1;
            --bg: #0f172a;
            --card: #1e293b;
            --text: #f8fafc;
            --muted: #94a3b8;
            --danger: #ef4444;
            --border: #334155;
        }}
        body {{ font-family: 'Outfit', sans-serif; background: var(--bg); color: var(--text); padding: 40px; line-height: 1.6;}}
        .container {{ max-width: 1100px; margin: 0 auto; }}
        header {{ text-align: center; margin-bottom: 60px; }}
        h1 {{ font-size: 3em; font-weight: 700; background: linear-gradient(135deg, #818cf8 0%, #c084fc 100%); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 10px; }}
        .subtitle {{ color: var(--muted); font-size: 1.2em; font-weight: 300; }}
        .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 20px; padding: 30px; margin-bottom: 40px; box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04); }}
        h2 {{ font-size: 1.8em; margin-bottom: 25px; border-left: 4px solid var(--primary); padding-left: 15px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th {{ text-align: left; color: var(--muted); padding: 15px; border-bottom: 2px solid var(--border); font-size: 0.85em; text-transform: uppercase; letter-spacing: 1px; }}
        td {{ padding: 15px; border-bottom: 1px solid var(--border); font-size: 0.95em; }}
        tr:last-child td {{ border-bottom: none; }}
        .host {{ color: var(--primary); font-family: 'Fira Code', 'Courier New', monospace; font-weight: 600; }}
        .badge {{ background: rgba(239, 68, 68, 0.1); color: var(--danger); padding: 6px 16px; border-radius: 30px; font-size: 0.8em; font-weight: 700; border: 1px solid rgba(239, 68, 68, 0.2); display: inline-block; }}
        .empty {{ text-align: center; color: var(--muted); padding: 60px; font-style: italic; border: 2px dashed var(--border); border-radius: 15px; grid-column: span 3; }}
        tr:hover {{ background: rgba(255, 255, 255, 0.02); transition: background 0.2s; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>TestSSL Analysis Report</h1>
            <p class="subtitle">Comprehensive Security Infrastructure Review</p>
        </header>

        <section class="card">
            <h2>Vulnerable SSL/TLS Protocols</h2>
            <table>
                <thead><tr><th>Target Host</th><th>Vulnerable Versions Detected</th></tr></thead>
                <tbody>
                    {''.join([f"<tr><td class='host'>{p['Host']}</td><td><span class='badge'>{p['Vulnerable_SSL_Versions']}</span></td></tr>" for p in protocols]) if protocols else "<tr><td colspan='2' class='empty'>No vulnerable SSL/TLS legacy versions detected on target systems.</td></tr>"}
                </tbody>
            </table>
        </section>

        <section class="card">
            <h2>Critical Security Findings</h2>
            <table>
                <thead><tr><th>Host</th><th>Finding</th><th>Severity Details</th></tr></thead>
                <tbody>
                    {''.join([f"<tr><td class='host'>{v['Host']}</td><td>{v['Vulnerability_Name']}</td><td><span class='badge'>{v['Status']}</span></td></tr>" for v in vulnerabilities]) if vulnerabilities else "<tr><td colspan='3' class='empty'>No critical vulnerabilities identified in current scan parameters.</td></tr>"}
                </tbody>
            </table>
        </div>
    </div>
</body>
</html>
"""
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html_template)

if __name__ == "__main__":
    input_file = 'testssl.txt'
    if os.path.exists(input_file):
        protos, vulns = parse_testssl(input_file)
        generate_csv(protos, 'ssl_versions.csv', ['Host', 'Vulnerable_SSL_Versions'])
        generate_csv(vulns, 'vulnerabilities.csv', ['Host', 'Vulnerability_Name', 'Status'])
        generate_html(protos, vulns, 'report.html')
        print(f"Success! Protos: {len(protos)}, Vulns: {len(vulns)}")
    else:
        print(f"Error: {input_file} not found.")
