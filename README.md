# 🛡️ Tirreno v2.0 — Web Security Intelligence Platform

Full-stack web security analysis tool with **SQLite history**, **Export JSON**, and **Print Report** features.

---

## ✨ Features

### 10 Analysis Modules (run in parallel)
| Module | What it does |
|---|---|
| 🌐 IP & Geolocation | IP, country, ASN, proxy/VPN, reverse DNS |
| 🗄️ DNS Records | A, AAAA, MX, NS, TXT, CNAME, CAA, SOA |
| 📝 WHOIS | Registrar, creation/expiry, domain age |
| 🔒 SSL/TLS | Validity, issuer, expiry, cipher, SANs |
| 📡 HTTP Headers | Security score A–F, missing/leaking headers |
| 🚪 Port Scanner | 24 common ports, dangerous service detection |
| ✉️ Email Security | SPF, DKIM, DMARC, BIMI |
| 🗂️ Subdomains | Wordlist-based discovery |
| 🛡️ WAF Detection | Cloudflare, AWS WAF, Akamai, Imperva, etc. |
| ⚙️ Tech Stack | Server, CMS, CDN, JS frameworks |

### New in v2.0
- 📋 **Scan History** — Persistent SQLite storage, full history table with stats
- ⬇️ **Export JSON** — Download complete scan data as JSON file
- 🖨️ **Print Report** — Browser print with clean styling
- 📊 **History Stats** — Total scans, unique domains, avg risk score
- 🔄 **Load Past Scans** — Click any history entry to reload full results
- 🗑️ **Delete Scans** — Remove individual or all history entries
- 🌍 **Page Info** — Title, meta description, redirects, links/forms count
- 📋 **All Headers** — Complete raw response headers table

---

## 🚀 Setup (5 minutes)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run
python app.py

# 3. Open browser
http://localhost:5000
```

---

## 📁 Project Structure

```
tirreno/
├── app.py              # Flask backend — all modules + SQLite + export
├── requirements.txt    # 4 Python dependencies
├── README.md
├── tirreno.db         # Auto-created SQLite database
└── templates/
    └── index.html      # Full dark dashboard UI
```

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | /api/scan | Run full scan |
| GET | /api/history | Get all history |
| GET | /api/history/:id | Get one scan by ID |
| DELETE | /api/history/:id | Delete one scan |
| DELETE | /api/history | Clear all history |
| GET | /api/export/:id | Download scan as JSON |
| GET | /api/stats | Get aggregate stats |

---

## ⚠️ Ethical Use

Only scan domains you own or have permission to scan.
