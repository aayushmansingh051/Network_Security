import re
import socket
import ssl
from urllib.parse import urlparse
import pandas as pd

FEATURE_COLUMNS = [
    "having_IP_Address", "URL_Length", "Shortining_Service",
    "having_At_Symbol", "double_slash_redirecting", "Prefix_Suffix",
    "having_Sub_Domain", "SSLfinal_State", "Domain_registeration_length",
    "Favicon", "port", "HTTPS_token", "Request_URL", "URL_of_Anchor",
    "Links_in_tags", "SFH", "Submitting_to_email", "Abnormal_URL",
    "Redirect", "on_mouseover", "RightClick", "popUpWidnow", "Iframe",
    "age_of_domain", "DNSRecord", "web_traffic", "Page_Rank",
    "Google_Index", "Links_pointing_to_page", "Statistical_report",
]

SHORTENERS = re.compile(
    r"(bit\.ly|goo\.gl|shorte\.st|tinyurl|ow\.ly|t\.co|is\.gd|buff\.ly|adf\.ly)"
)


def extract_features_from_url(url: str):
    raw_url = url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    domain = parsed.netloc.lower().split(":")[0]
    if not domain:
        raise ValueError("Invalid URL. Please include a valid domain name (e.g., https://example.com).")

    signals = []

    # 1. Having IP Address
    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    having_ip = -1 if re.match(ip_pattern, domain) else 1
    signals.append({
        "name": "IP Address in URL",
        "status": "safe" if having_ip == 1 else "risk",
        "detail": "Uses a standard domain name." if having_ip == 1 else "Uses a raw IP address instead of a domain."
    })

    # 2. URL Length
    length = len(raw_url)
    if length < 54:
        url_length = 1
        len_status, len_detail = "safe", f"Normal length ({length} characters)."
    elif length <= 75:
        url_length = 0
        len_status, len_detail = "warn", f"Slightly long ({length} characters)."
    else:
        url_length = -1
        len_status, len_detail = "risk", f"Unusually long ({length} characters)."
    signals.append({"name": "URL Length", "status": len_status, "detail": len_detail})

    # 3. Shortening Service
    shortening = -1 if SHORTENERS.search(domain) else 1
    signals.append({
        "name": "URL Shortener",
        "status": "safe" if shortening == 1 else "risk",
        "detail": "Not masked by a URL shortener." if shortening == 1 else "Uses a known link-shortening service."
    })

    # 4. Having @ Symbol
    at_symbol = -1 if "@" in raw_url else 1
    signals.append({
        "name": "'@' Symbol Check",
        "status": "safe" if at_symbol == 1 else "risk",
        "detail": "No '@' redirection trick found." if at_symbol == 1 else "Contains '@' which can obscure the real destination."
    })

    # 5. Double slash redirecting
    double_slash = -1 if raw_url.rfind("//") > 7 else 1

    # 6. Prefix / Suffix (-)
    prefix_suffix = -1 if "-" in domain else 1
    signals.append({
        "name": "Hyphen in Domain",
        "status": "safe" if prefix_suffix == 1 else "warn",
        "detail": "No hyphens in domain name." if prefix_suffix == 1 else "Contains hyphens (often used in lookalike domains)."
    })

    # 7. Sub-domains
    dot_count = domain.count(".")
    if dot_count == 1:
        sub_domain = 1
        sd_status, sd_detail = "safe", "Clean primary domain."
    elif dot_count == 2:
        sub_domain = 0
        sd_status, sd_detail = "warn", "Has one subdomain level."
    else:
        sub_domain = -1
        sd_status, sd_detail = "risk", f"Multiple nested subdomains ({dot_count} dots)."
    signals.append({"name": "Subdomain Depth", "status": sd_status, "detail": sd_detail})

    # 8. SSL final state (live TLS handshake)
    ssl_state = -1
    if parsed.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.settimeout(3)
                s.connect((domain, 443))
                ssl_state = 1
            ssl_status, ssl_detail = "safe", "Valid HTTPS/SSL certificate verified."
        except Exception:
            ssl_state = 0
            ssl_status, ssl_detail = "warn", "HTTPS used, but certificate verification failed or timed out."
    else:
        ssl_status, ssl_detail = "risk", "Insecure HTTP connection (no SSL/TLS)."
    signals.append({"name": "HTTPS / SSL Certificate", "status": ssl_status, "detail": ssl_detail})

    # 9. Port
    port = -1 if parsed.port and parsed.port not in (80, 443) else 1

    # 10. HTTPS token inside domain name
    https_token = -1 if "https" in domain else 1
    if https_token == -1:
        signals.append({
            "name": "Misleading 'https' Token",
            "status": "risk",
            "detail": "Contains the word 'https' inside the domain name itself."
        })

    # 11. DNS Record check
    try:
        socket.gethostbyname(domain)
        dns_record = 1
        dns_status, dns_detail = "safe", "Domain resolves to a valid DNS record."
    except Exception:
        dns_record = -1
        dns_status, dns_detail = "risk", "Domain failed DNS resolution (unreachable or nonexistent)."
    signals.append({"name": "DNS Resolution", "status": dns_status, "detail": dns_detail})

    row = {
        "having_IP_Address": having_ip,
        "URL_Length": url_length,
        "Shortining_Service": shortening,
        "having_At_Symbol": at_symbol,
        "double_slash_redirecting": double_slash,
        "Prefix_Suffix": prefix_suffix,
        "having_Sub_Domain": sub_domain,
        "SSLfinal_State": ssl_state,
        "Domain_registeration_length": 0,
        "Favicon": 1,
        "port": port,
        "HTTPS_token": https_token,
        "Request_URL": 0,
        "URL_of_Anchor": 0,
        "Links_in_tags": 0,
        "SFH": 0,
        "Submitting_to_email": 1,
        "Abnormal_URL": 1 if dns_record == 1 else -1,
        "Redirect": 0,
        "on_mouseover": 1,
        "RightClick": 1,
        "popUpWidnow": 1,
        "Iframe": 1,
        "age_of_domain": 0,
        "DNSRecord": dns_record,
        "web_traffic": 0,
        "Page_Rank": 0,
        "Google_Index": 1,
        "Links_pointing_to_page": 0,
        "Statistical_report": 1,
    }

    df = pd.DataFrame([row], columns=FEATURE_COLUMNS)
    return df, signals, domain