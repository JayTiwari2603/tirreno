"""
Tirreno v3 — Web Security Intelligence Platform
Built on v2 (all original functionality preserved).
NEW: IP geolocation map data, critical zones, content analysis,
     suspicious JS/phishing detection, bulk scan, mobile-first UI.
"""

from flask import Flask, render_template, request, jsonify, send_file
import socket, ssl, dns.resolver, whois, requests, datetime
import concurrent.futures
from urllib.parse import urlparse
import json, hashlib, re, time, sqlite3, os, io

app = Flask(__name__)

# ─── Database Setup (v2 unchanged) ───────────────────────────────────────────

DB_PATH = os.path.join(os.path.dirname(__file__), 'tirreno.db')

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT UNIQUE,
        domain TEXT,
        timestamp TEXT,
        risk_level TEXT,
        risk_score INTEGER,
        scan_time REAL,
        data TEXT
    )''')
    conn.commit()
    conn.close()

def save_scan(result: dict):
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('''INSERT OR REPLACE INTO scan_history
            (scan_id, domain, timestamp, risk_level, risk_score, scan_time, data)
            VALUES (?, ?, ?, ?, ?, ?, ?)''', (
            result.get('scan_id'),
            result.get('domain'),
            result.get('timestamp'),
            result.get('risk', {}).get('level', 'Unknown'),
            result.get('risk', {}).get('score', 0),
            result.get('scan_time', 0),
            json.dumps(result)
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB save error: {e}")

def get_history(limit=50):
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('''SELECT scan_id, domain, timestamp, risk_level, risk_score, scan_time
                     FROM scan_history ORDER BY id DESC LIMIT ?''', (limit,))
        rows = c.fetchall()
        conn.close()
        return [{'scan_id': r[0], 'domain': r[1], 'timestamp': r[2],
                 'risk_level': r[3], 'risk_score': r[4], 'scan_time': r[5]}
                for r in rows]
    except Exception:
        return []

def get_scan_by_id(scan_id: str):
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('SELECT data FROM scan_history WHERE scan_id = ?', (scan_id,))
        row = c.fetchone()
        conn.close()
        return json.loads(row[0]) if row else None
    except Exception:
        return None

def delete_scan(scan_id: str):
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('DELETE FROM scan_history WHERE scan_id = ?', (scan_id,))
        conn.commit(); conn.close()
        return True
    except Exception:
        return False

def clear_history():
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute('DELETE FROM scan_history')
        conn.commit(); conn.close()
        return True
    except Exception:
        return False

# ─── Utilities (v2 unchanged) ────────────────────────────────────────────────

def normalize_domain(target: str) -> str:
    target = target.strip().lower()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    domain = parsed.netloc or parsed.path
    domain = domain.split(":")[0]
    return domain

def is_valid_domain(domain: str) -> bool:
    pattern = re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
    return bool(pattern.match(domain))

# ─── Module 1: IP & Geolocation (v2 + lat/lon for map) ──────────────────────

def get_ip_info(domain: str) -> dict:
    try:
        ip = socket.gethostbyname(domain)
        r = requests.get(
            f"http://ip-api.com/json/{ip}"
            "?fields=status,message,country,countryCode,region,regionName,"
            "city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query",
            timeout=6)
        data = r.json()
        data["ip"] = ip
        try:
            data["rdns"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            data["rdns"] = "N/A"
        return data
    except Exception as e:
        return {"error": str(e), "ip": "Unresolvable"}

# ─── Module 2: DNS Records (v2 unchanged) ────────────────────────────────────

def make_resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    r.timeout = 4; r.lifetime = 6
    return r

def get_dns_records(domain: str) -> dict:
    records = {}
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "PTR"]
    resolver = make_resolver()
    for rtype in types:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except Exception:
            records[rtype] = []
    records["_total"] = sum(len(v) for k, v in records.items() if not k.startswith("_"))
    return records

# ─── Module 3: WHOIS (v2 unchanged) ──────────────────────────────────────────

def get_whois_info(domain: str) -> dict:
    try:
        w = whois.whois(domain)
        def fmt_date(d):
            if d is None: return "N/A"
            if isinstance(d, list): d = d[0]
            return str(d)
        def fmt_list(v):
            if v is None: return []
            if isinstance(v, list): return [str(x) for x in v]
            return [str(v)]
        creation = fmt_date(w.creation_date)
        expiry   = fmt_date(w.expiration_date)
        try:
            cdt = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            if cdt:
                age_days  = (datetime.datetime.now() - cdt.replace(tzinfo=None)).days
                age_years = round(age_days / 365, 1)
            else:
                age_years = None
        except Exception:
            age_years = None
        return {
            "registrar":       str(w.registrar) if w.registrar else "N/A",
            "creation_date":   creation,
            "expiration_date": expiry,
            "updated_date":    fmt_date(w.updated_date),
            "name_servers":    fmt_list(w.name_servers),
            "status":          fmt_list(w.status),
            "emails":          fmt_list(w.emails),
            "country":         str(w.country) if w.country else "N/A",
            "org":             str(w.org) if hasattr(w, "org") and w.org else "N/A",
            "age_years":       age_years,
        }
    except Exception as e:
        return {"error": str(e)}

# ─── Module 4: SSL / TLS (v2 unchanged) ──────────────────────────────────────

def get_ssl_info(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(socket.AF_INET), server_hostname=domain) as conn:
            conn.settimeout(6)
            conn.connect((domain, 443))
            cert   = conn.getpeercert()
            cipher = conn.cipher()
        subject = dict(x[0] for x in cert["subject"])
        issuer  = dict(x[0] for x in cert["issuer"])
        def parse_ssl_date(s):
            return datetime.datetime.strptime(s, "%b %d %H:%M:%S %Y %Z")
        not_before = parse_ssl_date(cert["notBefore"])
        not_after  = parse_ssl_date(cert["notAfter"])
        days_left  = (not_after - datetime.datetime.utcnow()).days
        san = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        return {
            "valid":          True,
            "subject_cn":     subject.get("commonName", "N/A"),
            "subject_org":    subject.get("organizationName", "N/A"),
            "issuer_cn":      issuer.get("commonName", "N/A"),
            "issuer_org":     issuer.get("organizationName", "N/A"),
            "not_before":     str(not_before.date()),
            "not_after":      str(not_after.date()),
            "days_remaining": days_left,
            "san":            san[:15],
            "serial":         cert.get("serialNumber", "N/A"),
            "version":        cert.get("version", "N/A"),
            "cipher":         cipher[0] if cipher else "N/A",
            "cipher_bits":    cipher[2] if cipher else "N/A",
        }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": f"Certificate verification failed: {e}"}
    except ConnectionRefusedError:
        return {"valid": False, "error": "Port 443 not open (no HTTPS)"}
    except Exception as e:
        return {"valid": False, "error": str(e)}

# ─── Module 5: HTTP Security Headers (v2 unchanged) ──────────────────────────

SECURITY_HEADERS = {
    "Strict-Transport-Security":    {"weight": 15, "desc": "Enforces HTTPS connections"},
    "Content-Security-Policy":      {"weight": 20, "desc": "Prevents XSS and injection attacks"},
    "X-Frame-Options":              {"weight": 10, "desc": "Prevents clickjacking"},
    "X-Content-Type-Options":       {"weight": 10, "desc": "Prevents MIME sniffing"},
    "Referrer-Policy":              {"weight": 10, "desc": "Controls referrer information"},
    "Permissions-Policy":           {"weight": 10, "desc": "Controls browser features"},
    "X-XSS-Protection":             {"weight": 5,  "desc": "Legacy XSS filter"},
    "Cross-Origin-Opener-Policy":   {"weight": 10, "desc": "Isolates browsing context"},
    "Cross-Origin-Resource-Policy": {"weight": 10, "desc": "Prevents cross-origin access"},
}
RISKY_HEADERS = ["X-Powered-By", "Server", "X-AspNet-Version", "X-AspNetMvc-Version"]

def detect_technologies(headers: dict, html: str) -> list:
    techs = []
    lower_headers = {k.lower(): v for k, v in headers.items()}
    lower_html = html.lower()
    server_map = {"nginx":"Nginx","apache":"Apache","iis":"IIS","litespeed":"LiteSpeed","caddy":"Caddy","gunicorn":"Gunicorn"}
    server_val = lower_headers.get("server", "")
    for key, name in server_map.items():
        if key in server_val:
            techs.append({"name": name, "category": "Web Server", "version": server_val})
    powered = lower_headers.get("x-powered-by", "")
    if powered:
        techs.append({"name": powered, "category": "Runtime", "version": ""})
    cdn_signals = {"cf-ray":"Cloudflare","x-amz-cf-id":"AWS CloudFront","x-cdn":"CDN","x-vercel-id":"Vercel","x-netlify-id":"Netlify","x-fastly-request-id":"Fastly"}
    for hdr, name in cdn_signals.items():
        if hdr in lower_headers:
            techs.append({"name": name, "category": "CDN / Hosting", "version": ""})
    cms_map = {"wp-content":"WordPress","wp-json":"WordPress","/drupal.js":"Drupal","joomla":"Joomla","shopify":"Shopify","magento":"Magento","squarespace":"Squarespace","wix.com":"Wix","ghost":"Ghost CMS"}
    for sig, name in cms_map.items():
        if sig in lower_html:
            techs.append({"name": name, "category": "CMS", "version": ""})
    js_map = {"react":"React","angular":"Angular","vue.js":"Vue.js","next.js":"Next.js","nuxt":"Nuxt.js","svelte":"Svelte","jquery":"jQuery","bootstrap":"Bootstrap","tailwind":"Tailwind CSS"}
    for sig, name in js_map.items():
        if sig in lower_html:
            techs.append({"name": name, "category": "Frontend", "version": ""})
    seen = set(); unique = []
    for t in techs:
        k = t["name"].lower()
        if k not in seen:
            seen.add(k); unique.append(t)
    return unique

def score_security_headers(found: dict) -> dict:
    score = 100; missing = []; present = []
    for header, meta in SECURITY_HEADERS.items():
        if found.get(header):
            present.append({"header": header, "value": found[header], "desc": meta["desc"]})
        else:
            score -= meta["weight"]
            missing.append({"header": header, "desc": meta["desc"], "weight": meta["weight"]})
    leaked = [{"header": h, "value": found[h]} for h in RISKY_HEADERS if found.get(h)]
    return {
        "score": max(0, score),
        "grade": "A" if score>=90 else "B" if score>=70 else "C" if score>=50 else "D" if score>=30 else "F",
        "missing": missing, "present": present, "leaked": leaked,
    }

def get_http_info(domain: str) -> dict:
    result = {"error": "Could not connect"}
    ua = "Mozilla/5.0 (compatible; Tirreno/3.0; +https://localhost)"
    for scheme in ["https", "http"]:
        try:
            resp = requests.get(f"{scheme}://{domain}", timeout=8, allow_redirects=True,
                                headers={"User-Agent": ua}, verify=True)
            headers_dict = dict(resp.headers)
            sec_headers  = {h: headers_dict.get(h) for h in list(SECURITY_HEADERS.keys()) + RISKY_HEADERS}
            html_snippet = resp.text[:8000]
            result = {
                "status_code":    resp.status_code,
                "final_url":      resp.url,
                "scheme":         scheme,
                "redirect_count": len(resp.history),
                "response_time":  round(resp.elapsed.total_seconds() * 1000),
                "content_type":   headers_dict.get("Content-Type", "N/A"),
                "content_length": headers_dict.get("Content-Length", "N/A"),
                "security_headers": sec_headers,
                "all_headers":    headers_dict,
                "header_score":   score_security_headers(sec_headers),
                "technologies":   detect_technologies(headers_dict, html_snippet),
                "page_title":     extract_title(html_snippet),
                "meta_desc":      extract_meta(html_snippet),
                "links_count":    html_snippet.count("<a "),
                "forms_count":    html_snippet.count("<form"),
                "scripts_count":  html_snippet.count("<script"),
            }
            break
        except requests.exceptions.SSLError:
            result["ssl_error"] = True
        except Exception as e:
            result["error"] = str(e)
    return result

def extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return m.group(1).strip()[:120] if m else "N/A"

def extract_meta(html: str) -> str:
    m = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']', html, re.IGNORECASE)
    if not m:
        m = re.search(r'<meta[^>]+content=["\'](.*?)["\'][^>]+name=["\']description["\']', html, re.IGNORECASE)
    return m.group(1).strip()[:200] if m else "N/A"

# ─── Module 6: Port Scanner (v2 unchanged) ───────────────────────────────────

COMMON_PORTS = {
    21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",
    80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",465:"SMTPS",
    587:"Submission",993:"IMAPS",995:"POP3S",1433:"MSSQL",
    3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",
    6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",
    8888:"HTTP-Alt2",27017:"MongoDB",9200:"Elasticsearch",
}
RISKY_PORTS = {21,23,1433,3306,3389,5432,5900,6379,27017,9200}

def check_port(args):
    ip, port = args
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.7)
        result = s.connect_ex((ip, port))
        s.close()
        return port if result == 0 else None
    except Exception:
        return None

def scan_ports(domain: str) -> list:
    try:
        ip = socket.gethostbyname(domain)
    except Exception:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
        results = list(ex.map(check_port, [(ip, p) for p in COMMON_PORTS]))
    open_ports = []
    for port, res in zip(COMMON_PORTS.keys(), results):
        if res is not None:
            open_ports.append({"port": port, "service": COMMON_PORTS[port],
                               "risky": port in RISKY_PORTS, "status": "open"})
    return open_ports

# ─── Module 7: Email Security (v2 unchanged) ─────────────────────────────────

def get_email_security(domain: str) -> dict:
    r = make_resolver(); result = {}
    try:
        txts = r.resolve(domain, "TXT")
        spf  = next((str(t) for t in txts if "v=spf1" in str(t)), None)
        result["spf"] = spf; result["spf_valid"] = spf is not None
    except Exception:
        result["spf"] = None; result["spf_valid"] = False
    try:
        dmarc = r.resolve(f"_dmarc.{domain}", "TXT")
        val   = str(list(dmarc)[0])
        result["dmarc"] = val; result["dmarc_valid"] = "v=DMARC1" in val
        m = re.search(r"p=(\w+)", val)
        result["dmarc_policy"] = m.group(1) if m else "none"
    except Exception:
        result["dmarc"] = None; result["dmarc_valid"] = False; result["dmarc_policy"] = "none"
    dkim_found = False
    for selector in ["default","google","k1","dkim","mail","selector1","selector2"]:
        try:
            r.resolve(f"{selector}._domainkey.{domain}", "TXT")
            dkim_found = True; result["dkim_selector"] = selector; break
        except Exception:
            pass
    result["dkim_valid"] = dkim_found
    try:
        mx_rec = r.resolve(domain, "MX")
        result["mx"] = sorted([str(x) for x in mx_rec])
    except Exception:
        result["mx"] = []
    try:
        r.resolve(f"default._bimi.{domain}", "TXT"); result["bimi"] = True
    except Exception:
        result["bimi"] = False
    return result

# ─── Module 8: Subdomain Enumeration (v2 unchanged) ──────────────────────────

SUBDOMAIN_WORDLIST = [
    "www","mail","ftp","smtp","pop","imap","ns1","ns2","admin","api",
    "dev","staging","test","beta","app","blog","shop","store","cdn",
    "static","assets","media","remote","vpn","portal","login","dashboard",
    "panel","forum","docs","help","support","git","gitlab","jenkins",
    "jira","confluence","m","mobile","old","new",
]

def enumerate_subdomains(domain: str) -> list:
    resolver = make_resolver(); resolver.timeout = 1; resolver.lifetime = 2
    def check_sub(sub):
        fqdn = f"{sub}.{domain}"
        try:
            ans = resolver.resolve(fqdn, "A")
            return {"subdomain": fqdn, "ips": [str(r) for r in ans]}
        except Exception:
            return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        results = list(ex.map(check_sub, SUBDOMAIN_WORDLIST))
    return [r for r in results if r is not None]

# ─── Module 9: Robots.txt & Sitemap (v2 unchanged) ───────────────────────────

def get_robots_sitemap(domain: str) -> dict:
    result = {}
    ua = "Mozilla/5.0 (compatible; Tirreno/1.0)"
    for path, key in [("/robots.txt","robots"),("/sitemap.xml","sitemap"),("/sitemap_index.xml","sitemap_index")]:
        try:
            r = requests.get(f"https://{domain}{path}", timeout=5, headers={"User-Agent": ua})
            if r.status_code == 200:
                result[key] = {"found": True, "content": r.text[:2000], "size": len(r.text)}
                if key == "robots":
                    disallowed = re.findall(r"Disallow:\s*(.+)", r.text)
                    result[key]["disallowed"] = [d.strip() for d in disallowed[:20]]
            else:
                result[key] = {"found": False}
        except Exception:
            result[key] = {"found": False}
    return result

# ─── Module 10: WAF Detection (v2 unchanged) ─────────────────────────────────

def detect_waf(domain: str) -> dict:
    waf_signatures = {
        "Cloudflare":  ["cf-ray","cloudflare","__cfduid"],
        "AWS WAF":     ["x-amzn-requestid","x-amz-cf-id"],
        "Akamai":      ["akamai","x-akamai-transformed"],
        "Imperva":     ["x-iinfo","incap_ses"],
        "F5 BIG-IP":   ["bigipserver","x-cnection"],
        "Sucuri":      ["x-sucuri-id"],
        "ModSecurity": ["mod_security","modsecurity"],
        "Barracuda":   ["barracuda_"],
    }
    try:
        probe_url = f"https://{domain}/?id=1%27%20OR%201=1--"
        r = requests.get(probe_url, timeout=6, allow_redirects=True, headers={"User-Agent":"Mozilla/5.0"})
        header_str = str(r.headers).lower() + r.text[:500].lower()
        detected = [name for name, sigs in waf_signatures.items() if any(sig.lower() in header_str for sig in sigs)]
        return {"detected": detected, "has_waf": len(detected) > 0, "probe_status": r.status_code}
    except Exception as e:
        return {"detected": [], "has_waf": False, "error": str(e)}

# ─── Module 11: Risk Scoring (v2 + content analysis contributions) ───────────

def calculate_risk(data: dict) -> dict:
    score = 0; findings = []
    def add(sev, text, pts):
        nonlocal score
        score += pts
        findings.append({"severity": sev, "text": text, "points": pts})

    ssl_data = data.get("ssl", {})
    if not ssl_data.get("valid"):
        add("critical", "No valid SSL certificate — data transmitted in plain text", 30)
    elif ssl_data.get("days_remaining", 999) < 14:
        add("critical", f"SSL certificate expires in {ssl_data['days_remaining']} days", 20)
    elif ssl_data.get("days_remaining", 999) < 30:
        add("high", f"SSL certificate expires soon ({ssl_data['days_remaining']} days)", 12)

    hdr = data.get("http", {}).get("header_score", {})
    hs  = hdr.get("score", 100)
    if hs < 40:   add("high",   f"Critically weak security headers (score {hs}/100)", 20)
    elif hs < 65: add("medium", f"Poor security headers (score {hs}/100)", 10)

    for leak in hdr.get("leaked", []):
        add("medium", f"Header '{leak['header']}' leaks server info: {leak['value']}", 5)

    for p in data.get("ports", []):
        if p.get("risky"):
            add("critical", f"Dangerous service exposed: {p['service']} (port {p['port']})", 15)

    em = data.get("email_security", {})
    if not em.get("spf_valid"):  add("medium", "No SPF record — domain vulnerable to email spoofing", 8)
    if not em.get("dmarc_valid"): add("medium", "No DMARC policy — phishing campaigns can abuse this domain", 8)
    elif em.get("dmarc_policy") == "none": add("low", "DMARC policy is 'none' — emails not rejected/quarantined", 4)
    if not em.get("dkim_valid"): add("low", "No DKIM found — email integrity not guaranteed", 4)

    ip = data.get("ip_info", {})
    if ip.get("proxy"): add("low", "IP flagged as proxy/VPN/Tor", 5)

    wh = data.get("whois", {})
    age = wh.get("age_years")
    if age is not None and age < 0.5:  add("high",   f"Very new domain ({round(age*12)} months old) — phishing risk indicator", 15)
    elif age is not None and age < 1:  add("medium",  "Domain is less than 1 year old — exercise caution", 8)

    # NEW: content analysis
    ca = data.get("content_analysis", {})
    if ca.get("phishing_keywords"):
        add("high", f"Phishing keywords on page: {', '.join(ca['phishing_keywords'][:3])}", 20)
    if ca.get("obfuscated_js_count", 0) >= 3:
        add("high", f"Heavy JS obfuscation detected ({ca['obfuscated_js_count']} patterns)", 15)
    if ca.get("hidden_iframes", 0) > 0:
        add("critical", f"{ca['hidden_iframes']} hidden iframe(s) detected — injection risk", 20)
    if ca.get("open_directory"):
        add("critical", "Open directory listing — file enumeration possible", 25)
    if ca.get("external_form_action"):
        add("critical", "Form submits data to external domain — credential harvesting risk", 25)

    score = min(100, score)
    if score >= 65:   level, color, emoji = "Critical", "#e74c3c", "🔴"
    elif score >= 40: level, color, emoji = "High",     "#e67e22", "🟠"
    elif score >= 20: level, color, emoji = "Medium",   "#f1c40f", "🟡"
    else:             level, color, emoji = "Low",      "#2ecc71", "🟢"

    return {
        "score": score, "level": level, "color": color, "emoji": emoji,
        "findings": findings,
        "summary": {
            "critical": sum(1 for f in findings if f["severity"]=="critical"),
            "high":     sum(1 for f in findings if f["severity"]=="high"),
            "medium":   sum(1 for f in findings if f["severity"]=="medium"),
            "low":      sum(1 for f in findings if f["severity"]=="low"),
            "total":    len(findings)
        }
    }

# ─── NEW Module 12: Content / Phishing Analysis ───────────────────────────────

SUSPICIOUS_JS = [
    r"eval\s*\(", r"unescape\s*\(", r"fromCharCode",
    r"\\x[0-9a-f]{2}", r"document\.write\s*\(",
    r"setTimeout\s*\(\s*[\"']", r"atob\s*\(",
    r"String\.fromCharCode", r"\\u00[0-9a-f]{2}",
]
PHISHING_KW = [
    "verify your account","confirm your identity","account suspended",
    "unusual activity detected","click here to login","update your payment",
    "your account has been","security alert","urgent action required",
    "limited time","confirm now","validate your","login to continue",
]

def analyze_content(domain: str) -> dict:
    out = {
        "phishing_keywords": [], "obfuscated_js_count": 0,
        "hidden_iframes": 0, "open_directory": False,
        "external_form_action": False, "meta_refresh": False,
        "password_on_http": False, "large_b64_blobs": 0,
    }
    try:
        ua   = "Mozilla/5.0 (compatible; Tirreno/3.0)"
        resp = requests.get(f"https://{domain}", timeout=8,
                            headers={"User-Agent": ua},
                            allow_redirects=True, verify=False)
        html = resp.text; lo = html.lower()
        out["phishing_keywords"]    = [kw for kw in PHISHING_KW if kw in lo]
        out["obfuscated_js_count"]  = sum(1 for p in SUSPICIOUS_JS if re.search(p, html))
        out["hidden_iframes"]       = len(re.findall(
            r'<iframe[^>]+(display\s*:\s*none|width=["\']0["\']|height=["\']0["\'])', html, re.I))
        out["open_directory"]       = "index of /" in lo or "parent directory" in lo
        out["external_form_action"] = bool(re.search(
            r'<form[^>]*action=["\']https?://(?!' + re.escape(domain) + ')', html, re.I))
        out["meta_refresh"]         = bool(re.search(r'<meta[^>]+http-equiv=["\']refresh["\']', html, re.I))
        out["password_on_http"]     = ("<input" in lo and 'type="password"' in lo and resp.url.startswith("http://"))
        b64 = re.findall(r'[A-Za-z0-9+/]{100,}={0,2}', html)
        out["large_b64_blobs"] = len(b64)
    except Exception as e:
        out["error"] = str(e)
    return out

# ─── NEW Module 13: Critical Zone Finder ──────────────────────────────────────

def find_critical_zones(data: dict) -> list:
    zones = []
    def add(sev, ztype, title, detail, fix):
        zones.append({"severity":sev,"type":ztype,"title":title,"detail":detail,"remediation":fix})

    ssl  = data.get("ssl", {})
    em   = data.get("email_security", {})
    http = data.get("http", {})
    ports= data.get("ports", [])
    wh   = data.get("whois", {})
    waf  = data.get("waf", {})
    ca   = data.get("content_analysis", {})
    hdr  = http.get("header_score", {})

    if not ssl.get("valid"):
        add("critical","ssl","No Valid SSL Certificate",ssl.get("error","No SSL"),"Install TLS cert — Let's Encrypt is free")
    elif ssl.get("days_remaining", 999) < 14:
        add("critical","ssl",f"SSL Expiring in {ssl['days_remaining']} Days",f"Expires {ssl.get('not_after')}","Renew immediately")
    elif ssl.get("days_remaining", 999) < 30:
        add("high","ssl","SSL Expiring Soon",f"{ssl['days_remaining']} days left","Schedule renewal now")

    if not em.get("spf_valid"):
        add("high","email","No SPF Record","Anyone can send email as this domain","Add: v=spf1 include:... -all")
    if not em.get("dmarc_valid"):
        add("high","email","No DMARC Policy","Domain usable in phishing campaigns","Add _dmarc TXT: v=DMARC1; p=quarantine")
    elif em.get("dmarc_policy") == "none":
        add("medium","email","DMARC Policy = none","Emails monitored but not blocked","Upgrade to p=quarantine or p=reject")
    if not em.get("dkim_valid"):
        add("medium","email","No DKIM Found","Email integrity unverifiable","Configure DKIM on mail server")

    risky_fix = {
        3389:"Restrict RDP behind VPN/firewall",22:"Restrict SSH to known IPs",
        3306:"Bind MySQL to localhost",5432:"Bind PostgreSQL to localhost",
        6379:"Redis: require AUTH + bind 127.0.0.1",27017:"Enable MongoDB auth",
        9200:"Elasticsearch needs auth + private net",5900:"VPN-gate VNC traffic",
        1433:"Firewall MSSQL externally",21:"Replace FTP with SFTP",
        23:"Disable Telnet, use SSH",8888:"Secure Jupyter Notebook",
    }
    for p in ports:
        if p.get("risky"):
            fix = risky_fix.get(p["port"], f"Review firewall for port {p['port']}")
            add("critical","port",f"Dangerous Port: {p['service']} ({p['port']})",f"{p['service']} publicly accessible",fix)

    age = wh.get("age_years")
    if age is not None and age < 0.25:
        add("critical","domain","Extremely New Domain",f"Registered {round(age*12)} month(s) ago","Verify before trusting")
    elif age is not None and age < 1:
        add("high","domain","Domain < 1 Year Old",f"Age: {age} years","Phishing-risk indicator")

    if not waf.get("has_waf"):
        add("medium","waf","No WAF Detected","Origin directly exposed to attacks","Deploy Cloudflare/AWS WAF/Sucuri")

    if hdr.get("score", 100) < 40:
        add("high","headers","Critically Weak Headers",f"Score: {hdr.get('score')}/100","Add CSP, HSTS, X-Frame-Options")
    for leak in hdr.get("leaked", []):
        add("low","headers","Server Info Leaked",f"{leak['header']}: {leak['value']}",f"Remove '{leak['header']}' from responses")

    if ca.get("open_directory"):
        add("critical","content","Open Directory Listing","File listing exposed","Disable in web server config")
    if ca.get("hidden_iframes", 0) > 0:
        add("critical","content","Hidden Iframes Detected",f"{ca['hidden_iframes']} hidden iframes","Audit and remove")
    if ca.get("obfuscated_js_count", 0) >= 3:
        add("high","content","Heavy JS Obfuscation",f"{ca['obfuscated_js_count']} suspicious patterns","Audit JS files for malicious code")
    if ca.get("phishing_keywords"):
        add("high","content","Phishing Language Found",f"Keywords: {', '.join(ca['phishing_keywords'][:3])}","Review page for social engineering")
    if ca.get("external_form_action"):
        add("critical","content","External Form Action","Form posts credentials externally","Fix form actions to post to own domain")
    if ca.get("meta_refresh"):
        add("medium","content","Meta-Refresh Redirect","Silent redirect tag found","Audit all meta-refresh tags")

    sev_order = {"critical":0,"high":1,"medium":2,"low":3}
    zones.sort(key=lambda z: sev_order.get(z["severity"],4))
    return zones

# ─── NEW Module 14: Bulk Quick Scan ──────────────────────────────────────────

def _quick_scan_one(domain: str) -> dict:
    domain = domain.strip().lower()
    if not domain or not is_valid_domain(domain):
        return {"domain": domain, "error": "Invalid"}
    start = time.time()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            f_ssl = ex.submit(get_ssl_info, domain)
            f_em  = ex.submit(get_email_security, domain)
            f_wh  = ex.submit(get_whois_info, domain)
            f_ip  = ex.submit(get_ip_info, domain)
        s = f_ssl.result(); e = f_em.result(); w = f_wh.result(); ip = f_ip.result()
        stub = {"ssl":s,"email_security":e,"whois":w,"ip_info":ip,
                "http":{},"ports":[],"content_analysis":{}}
        risk = calculate_risk(stub)
        return {
            "domain": domain, "ip": ip.get("ip"),
            "country": ip.get("country"), "city": ip.get("city"),
            "lat": ip.get("lat"), "lon": ip.get("lon"),
            "ssl_valid": s.get("valid"), "ssl_days": s.get("days_remaining"),
            "spf": e.get("spf_valid"), "dmarc": e.get("dmarc_valid"),
            "age_years": w.get("age_years"),
            "risk_score": risk["score"], "risk_level": risk["level"],
            "scan_time": round(time.time()-start, 2),
        }
    except Exception as ex:
        return {"domain": domain, "error": str(ex)}

# ─── Flask Routes ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def scan():
    payload    = request.get_json(silent=True) or {}
    raw_target = payload.get("domain", "").strip()
    if not raw_target:
        return jsonify({"error": "No domain provided"}), 400
    domain = normalize_domain(raw_target)
    if not is_valid_domain(domain):
        return jsonify({"error": f"'{domain}' does not look like a valid domain"}), 400

    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        f_ip      = ex.submit(get_ip_info,         domain)
        f_dns     = ex.submit(get_dns_records,      domain)
        f_whois   = ex.submit(get_whois_info,       domain)
        f_ssl     = ex.submit(get_ssl_info,         domain)
        f_http    = ex.submit(get_http_info,        domain)
        f_ports   = ex.submit(scan_ports,           domain)
        f_email   = ex.submit(get_email_security,   domain)
        f_subs    = ex.submit(enumerate_subdomains, domain)
        f_robots  = ex.submit(get_robots_sitemap,   domain)
        f_waf     = ex.submit(detect_waf,           domain)
        f_content = ex.submit(analyze_content,      domain)  # NEW

    result = {
        "domain":           domain,
        "timestamp":        datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "scan_id":          hashlib.md5(f"{domain}{time.time()}".encode()).hexdigest()[:10],
        "ip_info":          f_ip.result(),
        "dns_records":      f_dns.result(),
        "whois":            f_whois.result(),
        "ssl":              f_ssl.result(),
        "http":             f_http.result(),
        "ports":            f_ports.result(),
        "email_security":   f_email.result(),
        "subdomains":       f_subs.result(),
        "robots":           f_robots.result(),
        "waf":              f_waf.result(),
        "content_analysis": f_content.result(),       # NEW
        "scan_time":        round(time.time()-start, 2),
    }
    result["risk"]           = calculate_risk(result)
    result["critical_zones"] = find_critical_zones(result)  # NEW
    save_scan(result)
    return jsonify(result)

@app.route("/api/history", methods=["GET"])
def history():
    return jsonify(get_history(50))

@app.route("/api/history/<scan_id>", methods=["GET"])
def history_detail(scan_id):
    data = get_scan_by_id(scan_id)
    if not data:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(data)

@app.route("/api/history/<scan_id>", methods=["DELETE"])
def delete_history_item(scan_id):
    return jsonify({"success": delete_scan(scan_id)})

@app.route("/api/history", methods=["DELETE"])
def clear_all_history():
    return jsonify({"success": clear_history()})

@app.route("/api/export/<scan_id>", methods=["GET"])
def export_json(scan_id):
    data = get_scan_by_id(scan_id)
    if not data:
        return jsonify({"error": "Scan not found"}), 404
    buf = io.BytesIO(json.dumps(data, indent=2).encode())
    buf.seek(0)
    return send_file(buf, mimetype="application/json", as_attachment=True,
                     download_name=f"tirreno-{data['domain']}-{scan_id}.json")

@app.route("/api/stats", methods=["GET"])
def stats():
    try:
        conn = sqlite3.connect(DB_PATH)
        c    = conn.cursor()
        c.execute("SELECT COUNT(*) FROM scan_history")
        total = c.fetchone()[0]
        c.execute("SELECT COUNT(DISTINCT domain) FROM scan_history")
        unique_domains = c.fetchone()[0]
        c.execute("SELECT AVG(risk_score) FROM scan_history")
        avg_risk = round(c.fetchone()[0] or 0, 1)
        c.execute("SELECT risk_level, COUNT(*) FROM scan_history GROUP BY risk_level")
        risk_dist = dict(c.fetchall())
        conn.close()
        return jsonify({"total_scans":total,"unique_domains":unique_domains,
                        "avg_risk_score":avg_risk,"risk_distribution":risk_dist})
    except Exception as e:
        return jsonify({"error": str(e)})

# NEW: bulk scan
@app.route("/api/bulk-scan", methods=["POST"])
def bulk_scan():
    if "file" in request.files:
        raw = request.files["file"].read().decode("utf-8", errors="ignore")
    else:
        payload = request.get_json(silent=True) or {}
        raw = payload.get("domains", "")
    lines   = [l.strip() for l in re.split(r"[\r\n,;]+", str(raw)) if l.strip()]
    domains = list(dict.fromkeys(
        normalize_domain(l) for l in lines if is_valid_domain(normalize_domain(l))
    ))[:100]
    if not domains:
        return jsonify({"error": "No valid domains found"}), 400
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(_quick_scan_one, domains))
    results.sort(key=lambda x: x.get("risk_score", 0), reverse=True)
    by_level = {}
    for r in results:
        lv = r.get("risk_level","Unknown"); by_level[lv] = by_level.get(lv,0)+1
    return jsonify({"total":len(results),"by_level":by_level,"results":results})

if __name__ == "__main__":
    init_db()
    print("╔════════════════════════════════════════╗")
    print("║  Tirreno v3 — Security Intelligence   ║")
    print("║  http://localhost:5000                 ║")
    print("╚════════════════════════════════════════╝")
    app.run(debug=False, host="0.0.0.0", port=5000)
