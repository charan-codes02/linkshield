import os
from flask import Flask, request, jsonify
from flask_cors import CORS
import ssl, socket, requests
from datetime import datetime
from urllib.parse import urlparse

app = Flask(__name__)
CORS(app)
VT_API_KEY = os.environ.get("VT_API_KEY")

def get_domain(link):
    if not link.startswith("http"):
        link = "https://" + link
    return urlparse(link).netloc

def check_ssl(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days = (expiry - datetime.utcnow()).days
        issuer = dict(x[0] for x in cert["issuer"]).get("organizationName", "Unknown")
        return {"status": "Valid", "issuer": issuer, "days_left": days}
    except Exception:
        return {"status": "Invalid / Not Found", "issuer": "-", "days_left": "-"}

def check_domain_age(domain):
    try:
        data = requests.get("https://rdap.org/domain/" + domain, timeout=8).json()
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                created = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                age_days = (datetime.now(created.tzinfo) - created).days
                return {"created": str(created.date()), "age_days": age_days}
    except Exception:
        pass
    return {"created": "Unknown", "age_days": "Unknown"}

def check_virustotal(link):
    try:
        import base64
        if not link.startswith("http"):
            link = "https://" + link
        url_id = base64.urlsafe_b64encode(link.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY}
        data = requests.get("https://www.virustotal.com/api/v3/urls/" + url_id, headers=headers, timeout=10).json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return {"malicious": stats["malicious"], "suspicious": stats["suspicious"], "harmless": stats["harmless"]}
    except Exception:
        return {"malicious": "Not scanned yet", "suspicious": "-", "harmless": "-"}

@app.route("/scan", methods=["POST"])
def scan():
    link = request.json.get("url", "")
    domain = get_domain(link)
    return jsonify({
        "domain": domain,
        "ssl": check_ssl(domain),
        "domain_age": check_domain_age(domain),
        "virustotal": check_virustotal(link)
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))