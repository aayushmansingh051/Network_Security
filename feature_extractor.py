import re
import socket
import ssl
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

import pandas as pd
import requests
import whois
from bs4 import BeautifulSoup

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

SUSPICIOUS_KEYWORDS = re.compile(
    r"(fake|phish|scam|verify|login|signin|update|secure|account|bank|free|reward|winner)",
    re.IGNORECASE,
)

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
}


def _is_private_or_loopback(domain: str) -> bool:
    """Block internal/private IPs to prevent SSRF when fetching HTML."""
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(domain))
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except Exception:
        return True


def _get_first_date(val):
    if isinstance(val, list):
        val = val[0] if val else None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    return None


def _is_same_domain(url_a: str, domain: str) -> bool:
    if not url_a or url_a.startswith(("#", "/", "javascript:", "mailto:")):
        return True
    parsed = urlparse(url_a)
    host = parsed.netloc.lower().split(":")[0]
    return not host or domain in host or host in domain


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
        url_length, len_status, len_detail = 1, "safe", f"Normal length ({length} characters)."
    elif length <= 75:
        url_length, len_status, len_detail = 0, "warn", f"Slightly long ({length} characters)."
    else:
        url_length, len_status, len_detail = -1, "risk", f"Unusually long ({length} characters)."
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
    if dot_count <= 1:
        sub_domain, sd_status, sd_detail = 1, "safe", "Clean primary domain."
    elif dot_count == 2:
        sub_domain, sd_status, sd_detail = 0, "warn", "Has one subdomain level."
    else:
        sub_domain, sd_status, sd_detail = -1, "risk", f"Multiple nested subdomains ({dot_count} dots)."
    signals.append({"name": "Subdomain Depth", "status": sd_status, "detail": sd_detail})

    # Suspicious keyword heuristic signal (for user visibility)
    if SUSPICIOUS_KEYWORDS.search(domain):
        signals.append({
            "name": "Suspicious Domain Keyword",
            "status": "risk",
            "detail": "Domain contains high-risk words commonly used in phishing or impersonation."
        })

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

    # 12. WHOIS checks: Domain age & registration length
    domain_reg_len = 0
    age_of_domain = 0
    if dns_record == 1 and having_ip == 1:
        try:
            w = whois.whois(domain)
            now = datetime.now(timezone.utc)
            creation = _get_first_date(w.creation_date)
            expiry = _get_first_date(w.expiration_date)

            if creation:
                age_days = (now - creation).days
                age_of_domain = 1 if age_days >= 180 else -1
                signals.append({
                    "name": "Domain Age (WHOIS)",
                    "status": "safe" if age_of_domain == 1 else "risk",
                    "detail": f"Domain is ~{age_days} days old."
                })
            if expiry and creation:
                reg_days = (expiry - creation).days
                domain_reg_len = 1 if reg_days >= 365 else -1
        except Exception:
            pass

    # 13. Live HTML / DOM Feature Extraction (with SSRF guard & strict timeout)
    favicon = 0
    request_url = 0
    url_of_anchor = 0
    links_in_tags = 0
    sfh = 0
    submitting_to_email = 1
    redirect = 0
    on_mouseover = 1
    right_click = 1
    popup_window = 1
    iframe = 1
    abnormal_url = 1 if dns_record == 1 else -1

    if dns_record == 1 and not _is_private_or_loopback(domain):
        try:
            resp = requests.get(raw_url, headers=HEADERS, timeout=4, allow_redirects=True)
            html = resp.text or ""
            soup = BeautifulSoup(html, "html.parser")

            # Redirects
            num_redirects = len(resp.history)
            redirect = 1 if num_redirects <= 1 else (0 if num_redirects <= 3 else -1)

            # Favicon
            icon_tag = soup.find("link", rel=lambda x: x and "icon" in " ".join(x).lower() if isinstance(x, list) else (x and "icon" in x.lower()))
            if icon_tag and icon_tag.get("href"):
                favicon = 1 if _is_same_domain(icon_tag["href"], domain) else -1
            else:
                favicon = 1

            # Request_URL (img, audio, embed, iframe)
            media_tags = soup.find_all(["img", "audio", "embed", "iframe"], src=True)
            if media_tags:
                ext = sum(1 for t in media_tags if not _is_same_domain(t["src"], domain))
                ratio = ext / len(media_tags)
                request_url = 1 if ratio < 0.22 else (0 if ratio <= 0.61 else -1)

            # URL_of_Anchor
            anchors = soup.find_all("a", href=True)
            if anchors:
                bad = sum(
                    1 for a in anchors
                    if a["href"].startswith(("#", "javascript:")) or not _is_same_domain(a["href"], domain)
                )
                ratio = bad / len(anchors)
                url_of_anchor = 1 if ratio < 0.31 else (0 if ratio <= 0.67 else -1)

            # Links_in_tags (link, script, meta)
            tag_links = soup.find_all(["link", "script"], href=True) + soup.find_all("script", src=True)
            if tag_links:
                ext = sum(
                    1 for t in tag_links
                    if not _is_same_domain(t.get("href") or t.get("src"), domain)
                )
                ratio = ext / len(tag_links)
                links_in_tags = 1 if ratio < 0.17 else (0 if ratio <= 0.81 else -1)

            # SFH (Server Form Handler) & Submitting_to_email
            forms = soup.find_all("form")
            if forms:
                for f in forms:
                    action = (f.get("action") or "").strip().lower()
                    if action in ("", "about:blank"):
                        sfh = -1
                    elif action.startswith("mailto:"):
                        submitting_to_email = -1
                        sfh = -1
                    elif not _is_same_domain(action, domain):
                        sfh = 0 if sfh != -1 else -1
                if sfh == 0:
                    sfh = 1

            # HTML/JS behavioral checks
            html_lower = html.lower()
            if "onmouseover" in html_lower and "window.status" in html_lower:
                on_mouseover = -1
            if "event.button==2" in html_lower or "contextmenu" in html_lower:
                right_click = -1
            if "alert(" in html_lower or "window.open(" in html_lower:
                popup_window = -1
            if soup.find("iframe", attrs={"frameborder": "0"}):
                iframe = -1

            signals.append({
                "name": "Live HTML & DOM Scan",
                "status": "safe" if (sfh != -1 and submitting_to_email == 1) else "risk",
                "detail": f"Inspected page HTML ({len(anchors)} links, {len(forms)} form(s), {num_redirects} redirect(s))."
            })
        except Exception:
            signals.append({
                "name": "Live HTML & DOM Scan",
                "status": "warn",
                "detail": "Could not fetch page HTML (timeout, blocked, or unreachable)."
            })

    row = {
        "having_IP_Address": having_ip,
        "URL_Length": url_length,
        "Shortining_Service": shortening,
        "having_At_Symbol": at_symbol,
        "double_slash_redirecting": double_slash,
        "Prefix_Suffix": prefix_suffix,
        "having_Sub_Domain": sub_domain,
        "SSLfinal_State": ssl_state,
        "Domain_registeration_length": domain_reg_len,
        "Favicon": favicon,
        "port": port,
        "HTTPS_token": https_token,
        "Request_URL": request_url,
        "URL_of_Anchor": url_of_anchor,
        "Links_in_tags": links_in_tags,
        "SFH": sfh,
        "Submitting_to_email": submitting_to_email,
        "Abnormal_URL": abnormal_url,
        "Redirect": redirect,
        "on_mouseover": on_mouseover,
        "RightClick": right_click,
        "popUpWidnow": popup_window,
        "Iframe": iframe,
        "age_of_domain": age_of_domain,
        "DNSRecord": dns_record,
        "web_traffic": 0,
        "Page_Rank": 0,
        "Google_Index": 1 if dns_record == 1 else -1,
        "Links_pointing_to_page": 0,
        "Statistical_report": 1 if (having_ip == 1 and shortening == 1) else -1,
    }

    df = pd.DataFrame([row], columns=FEATURE_COLUMNS)
    return df, signals, domain