import asyncio
import csv
import io
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, request, jsonify, send_from_directory, Response
import dns.resolver
import dns.exception

app = Flask(__name__, static_folder='static')

# Global scan state
scan_state = {
    "running": False,
    "total": 0,
    "checked": 0,
    "results": [],
    "start_time": None,
}

DOMAIN_REGEX = re.compile(
    r'^(?!-)([A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,}$'
)

def is_valid_domain(s):
    s = s.strip().lower()
    # Strip protocol/path if present
    s = re.sub(r'^https?://', '', s)
    s = s.split('/')[0].split('@')[-1]
    # Remove port
    s = re.sub(r':\d+$', '', s)
    if not s or len(s) > 253:
        return None
    if DOMAIN_REGEX.match(s):
        return s
    return None

def extract_domains_from_text(text):
    domains = set()
    lines = text.replace('\r', '').split('\n')
    for line in lines:
        # Try splitting by common CSV delimiters
        for part in re.split(r'[,;\t|]', line):
            part = part.strip().strip('"').strip("'")
            d = is_valid_domain(part)
            if d:
                domains.add(d)
    return list(domains)

def extract_domains_from_csv(file_content):
    domains = set()
    text = file_content.decode('utf-8', errors='ignore')
    try:
        reader = csv.reader(io.StringIO(text))
        for row in reader:
            for cell in row:
                cell = cell.strip().strip('"').strip("'")
                d = is_valid_domain(cell)
                if d:
                    domains.add(d)
    except Exception:
        # Fallback: treat as plain text
        return extract_domains_from_text(text)
    return list(domains)

def check_dmarc(domain):
    dmarc_host = f"_dmarc.{domain}"
    result = {
        "domain": domain,
        "dmarc_status": "missing",
        "dmarc_record": "",
    }
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        answers = resolver.resolve(dmarc_host, 'TXT')
        for rdata in answers:
            txt = b"".join(rdata.strings).decode('utf-8', errors='ignore')
            if txt.lower().startswith('v=dmarc1'):
                result["dmarc_record"] = txt
                # Parse policy
                match = re.search(r'p=(\w+)', txt, re.IGNORECASE)
                if match:
                    policy = match.group(1).lower()
                    if policy == 'reject':
                        result["dmarc_status"] = "reject"
                    elif policy == 'quarantine':
                        result["dmarc_status"] = "quarantine"
                    elif policy == 'none':
                        result["dmarc_status"] = "none"
                    else:
                        result["dmarc_status"] = "none"
                else:
                    result["dmarc_status"] = "none"
                break
    except dns.resolver.NXDOMAIN:
        result["dmarc_status"] = "missing"
    except dns.resolver.NoAnswer:
        result["dmarc_status"] = "missing"
    except dns.exception.Timeout:
        result["dmarc_status"] = "timeout"
        result["dmarc_record"] = "DNS timeout"
    except Exception as e:
        result["dmarc_status"] = "error"
        result["dmarc_record"] = str(e)[:100]
    return result

def run_scan(domains):
    global scan_state
    scan_state["running"] = True
    scan_state["total"] = len(domains)
    scan_state["checked"] = 0
    scan_state["results"] = []
    scan_state["start_time"] = time.time()

    max_workers = min(100, len(domains))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(check_dmarc, d): d for d in domains}
        for future in as_completed(futures):
            try:
                res = future.result()
            except Exception as e:
                res = {
                    "domain": futures[future],
                    "dmarc_status": "error",
                    "dmarc_record": str(e)[:100],
                }
            scan_state["results"].append(res)
            scan_state["checked"] += 1

    scan_state["running"] = False

@app.route('/')
def index():
    return send_from_directory('static', 'index.html')

@app.route('/scan', methods=['POST'])
def start_scan():
    global scan_state
    if scan_state["running"]:
        return jsonify({"error": "Scan already running"}), 400

    domains = []

    # Handle CSV upload
    if 'csv_file' in request.files:
        f = request.files['csv_file']
        content = f.read()
        domains.extend(extract_domains_from_csv(content))

    # Handle pasted text
    pasted = request.form.get('pasted_domains', '')
    if pasted.strip():
        domains.extend(extract_domains_from_text(pasted))

    # Deduplicate
    domains = list(set(domains))

    if not domains:
        return jsonify({"error": "No valid domains found"}), 400

    if len(domains) > 10000:
        domains = domains[:10000]

    # Run scan in background thread
    thread = threading.Thread(target=run_scan, args=(domains,))
    thread.daemon = True
    thread.start()

    return jsonify({"message": f"Scan started for {len(domains)} domains", "total": len(domains)})

@app.route('/progress')
def get_progress():
    global scan_state
    return jsonify({
        "running": scan_state["running"],
        "total": scan_state["total"],
        "checked": scan_state["checked"],
        "results": scan_state["results"],
        "elapsed": round(time.time() - scan_state["start_time"], 1) if scan_state["start_time"] else 0,
    })

@app.route('/export')
def export_csv():
    global scan_state
    results = scan_state["results"]
    # Exclude reject domains
    filtered = [r for r in results if r["dmarc_status"] != "reject"]

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["domain", "dmarc_status", "dmarc_record"])
    writer.writeheader()
    writer.writerows(filtered)

    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={"Content-Disposition": "attachment; filename=dmarc_results.csv"}
    )

if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=5000)
