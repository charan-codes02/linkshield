import os
import ssl
import socket
import base64
import requests
from flask import Flask, request, jsonify
from flask_cors import CORS
from datetime import datetime, timezone
from urllib.parse import urlparse

app = Flask(__name__)
CORS(app)

VT_API_KEY = os.environ.get("VT_API_KEY")

FREE_HOSTING = [
    "netlify.app", "vercel.app", "github.io", "pages.dev",
    "web.app", "firebaseapp.com", "onrender.com",
    "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com"
]

def clean_link(link):
    link = link.strip()
    while True:
        lower = link.lower()
        if lower.startswith("https://https://") or lower.startswith("https://http://"):
            link = link[8:]
        elif lower.startswith("http://https://") or lower.startswith("http://http://"):
            link = link[7:]
        else:
            break
    lower = link.lower()
    if lower.startswith("https://"):
        link = "https://" + link[8:]
    elif lower.startswith("http://"):
        link = "http://" + link[7:]
    else:
        link = "https://" + link
    return link

def get_domain(link):
    domain = urlparse(link).netloc.lower()
    domain = domain.split(":")[0]
    domain = domain.split("@")[-1]
    return domain

def check_ssl(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days = (expiry - datetime.now(timezone.utc).replace(tzinfo=None)).days
        issuer = dict(x[0] for x in cert["issuer"]).get("organizationName", "Unknown")
        return {"status": "Valid", "issuer": issuer, "days_left": days}
    except Exception:
        return {"status": "Invalid / Domain Not Found", "issuer": "-", "days_left": "-"}

def check_domain_age(domain):
    clean_domain = domain.replace("www.", "")
    for hosting in FREE_HOSTING:
        if clean_domain.endswith("." + hosting):
            return {"created": "Subdomain (Free Hosting)", "age_days": "-"}
    try:
        parts = clean_domain.split(".")
        if len(parts) > 2:
            clean_domain = ".".join(parts[-2:])
        data = requests.get("https://rdap.org/domain/" + clean_domain, timeout=8).json()
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                created = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                age_days = (datetime.now(timezone.utc) - created).days
                return {"created": str(created.date()), "age_days": age_days}
    except Exception:
        pass
    return {"created": "Domain Not Found", "age_days": "-"}

def check_virustotal(link):
    try:
        if not VT_API_KEY:
            return {"malicious": "API key missing", "suspicious": "-", "harmless": "-"}
        url_id = base64.urlsafe_b64encode(link.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY}
        response = requests.get(
            "https://www.virustotal.com/api/v3/urls/" + url_id,
            headers=headers,
            timeout=10
        )
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious": stats["malicious"],
            "suspicious": stats["suspicious"],
            "harmless": stats["harmless"]
        }
    except Exception:
        return {"malicious": "No Report Available", "suspicious": "-", "harmless": "-"}

@app.route("/")
def home():
    return "LinkShield Backend V5 Running"

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    link = clean_link(data.get("url", ""))
    domain = get_domain(link)

    return jsonify({
        "domain": domain,
        "ssl": check_ssl(domain),
        "domain_age": check_domain_age(domain),
        "virustotal": check_virustotal(link)
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
