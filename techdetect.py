"""
TechDetect — Domain intelligence via DNS, SSL, and HTTP analysis.
Real-time tech stack detection from public infrastructure signals.

Usage:
    python techdetect.py clay.com
    python techdetect.py clay.com --layers dns
    python techdetect.py clay.com --layers dns,ssl
    python techdetect.py domains.txt --output results.json
    python techdetect.py domains.txt --output results.csv --layers dns
"""

import argparse
import asyncio
import csv
import json
import sys
import ssl
import socket
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

try:
    import dns.resolver
    import dns.rdatatype
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

# ---------------------------------------------------------------------------
# Fingerprint database
# ---------------------------------------------------------------------------

SPF_VENDORS = {
    "spf.protection.outlook.com": ("microsoft_365", "email"),
    "_spf.google.com": ("google_workspace", "email"),
    "spf.hubspot.com": ("hubspot", "marketing"),
    "spf.salesforce.com": ("salesforce", "crm"),
    "sendgrid.net": ("sendgrid", "email_delivery"),
    "spf.mandrillapp.com": ("mailchimp", "marketing"),
    "spf.sendinblue.com": ("brevo", "marketing"),
    "amazonses.com": ("amazon_ses", "email_delivery"),
    "mailgun.org": ("mailgun", "email_delivery"),
    "spf.zoho.eu": ("zoho", "email"),
    "spf.zoho.com": ("zoho", "email"),
    "zoho.com": ("zoho", "email"),
    "transmail.net": ("zoho", "email_delivery"),
    "eu.transmail.net": ("zoho", "email_delivery"),
    "zcsend.net": ("zoho_campaigns", "marketing"),
    "eu.zcsend.net": ("zoho_campaigns", "marketing"),
    "zohobooks.com": ("zoho_books", "finance"),
    "eu-sender.zohobooks.com": ("zoho_books", "finance"),
    "zohomail.com": ("zoho_mail", "email"),
    "zohomail.eu": ("zoho_mail", "email"),
    "zohodesk.com": ("zoho_desk", "support"),
    "spf.freshdesk.com": ("freshdesk", "support"),
    "mktomail.com": ("marketo", "marketing"),
    "spf.messagelabs.com": ("symantec_email", "security"),
    "pphosted.com": ("proofpoint", "security"),
    "spf.mtasv.net": ("postmark", "email_delivery"),
    "mail.zendesk.com": ("zendesk", "support"),
    "servers.mcsv.net": ("mailchimp", "marketing"),
    "spf.klaviyo.com": ("klaviyo", "marketing"),
    "em.sailthru.com": ("sailthru", "marketing"),
    "spf.sparkpostmail.com": ("sparkpost", "email_delivery"),
    "mimecast": ("mimecast", "security"),
    "barracuda": ("barracuda", "security"),
}

MX_VENDORS = {
    "protection.outlook.com": "microsoft_365",
    "google.com": "google_workspace",
    "googlemail.com": "google_workspace",
    "zoho.eu": "zoho",
    "zoho.com": "zoho",
    "zohomail.com": "zoho_mail",
    "zohomail.eu": "zoho_mail",
    "pphosted.com": "proofpoint",
    "mimecast.com": "mimecast",
    "barracudanetworks.com": "barracuda",
    "messagelabs.com": "symantec_email",
    "protonmail.ch": "protonmail",
    "mail.protection.outlook.com": "microsoft_365",
    "secureserver.net": "godaddy",
    "emailsrvr.com": "rackspace",
}

NS_VENDORS = {
    "cloudflare.com": "cloudflare",
    "awsdns": "aws_route53",
    "azure-dns": "azure_dns",
    "googledomains.com": "google_domains",
    "google.com": "google_cloud_dns",
    "domaincontrol.com": "godaddy",
    "registrar-servers.com": "namecheap",
    "digitalocean.com": "digitalocean",
    "ovh.net": "ovh",
    "hetzner.com": "hetzner",
    "transip.nl": "transip",
    "combell.com": "combell",
}

# Patterns matched with startswith() — use longer prefixes to avoid false positives.
# Short patterns (2-3 chars) only match exact or with separator (handled separately).
SUBDOMAIN_PATTERNS_PREFIX = {
    "d365": ("dynamics_365", "erp"),
    "dynamics": ("dynamics_365", "erp"),
    "erp": ("erp_generic", "erp"),
    "sap": ("sap", "erp"),
    "navision": ("dynamics_nav", "erp"),
    "movex": ("movex", "erp"),
    "crm": ("crm_generic", "crm"),
    "sharepoint": ("sharepoint", "collaboration"),
    "citrix": ("citrix", "network"),
    "jira": ("jira", "devtools"),
    "confluence": ("confluence", "devtools"),
    "gitlab": ("gitlab", "devtools"),
    "grafana": ("grafana", "monitoring"),
    "prometheus": ("prometheus", "monitoring"),
    "zabbix": ("zabbix", "monitoring"),
    "adfs": ("adfs", "identity"),
    "webmail": ("webmail", "email"),
    "autodiscover": ("exchange", "email"),
}

# Short patterns — exact match only (or with separator like nav-* nav.*)
SUBDOMAIN_PATTERNS_EXACT = {
    "nav": ("dynamics_nav", "erp"),
    "ax": ("dynamics_ax", "erp"),
    "gp": ("dynamics_gp", "erp"),
    "bc": ("dynamics_bc", "erp"),
    "vpn": ("vpn", "network"),
    "rdp": ("rdp", "network"),
    "sso": ("sso", "identity"),
    "owa": ("outlook_web", "email"),
    "mail": ("mail_server", "email"),
    "smtp": ("smtp", "email"),
    "imap": ("imap", "email"),
    "teams": ("teams", "collaboration"),
    "remote": ("remote_access", "network"),
    "login": ("login", "identity"),
}

HTTP_SERVER_MAP = {
    "nginx": "nginx",
    "apache": "apache",
    "microsoft-iis": "iis",
    "litespeed": "litespeed",
    "cloudflare": "cloudflare",
    "openresty": "openresty",
    "caddy": "caddy",
}

CDN_HEADERS = {
    "cf-ray": "cloudflare",
    "x-amz-cf-id": "aws_cloudfront",
    "x-vercel-id": "vercel",
    "x-netlify-request-id": "netlify",
    "x-fastly-request-id": "fastly",
    "x-azure-ref": "azure_cdn",
    "x-cache": None,  # generic CDN indicator
}

CMS_PATHS = {
    "/wp-login.php": "wordpress",
    "/wp-admin/": "wordpress",
    "/administrator/": "joomla",
    "/user/login": "drupal",
    "/ghost/": "ghost",
    "/typo3/": "typo3",
}

# ---------------------------------------------------------------------------
# DNS layer
# ---------------------------------------------------------------------------

async def detect_dns(domain: str) -> dict:
    """Layer 1: DNS record analysis."""
    if not HAS_DNSPYTHON:
        return {"error": "dnspython not installed. Run: pip install dnspython"}

    result = {
        "email_provider": None,
        "has_microsoft_365": False,
        "has_microsoft_teams": False,
        "has_google_workspace": False,
        "mx_records": [],
        "dns_provider": None,
        "azure_services": [],
        "crm_detected": None,
        "marketing_tools": [],
        "security_tools": [],
        "email_delivery_tools": [],
        "dmarc_policy": None,
        "spf_includes_count": 0,
        "vendors_detected": [],
        "_dns_raw": {},
    }

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10

    # MX records
    mx_records = []
    try:
        answers = resolver.resolve(domain, "MX")
        mx_records = [(r.preference, str(r.exchange).rstrip(".").lower()) for r in answers]
        result["_dns_raw"]["mx"] = [{"priority": p, "host": h} for p, h in mx_records]
        result["mx_records"] = [h for _, h in sorted(mx_records)]
    except Exception:
        pass

    # Detect email provider from MX
    for _, host in sorted(mx_records):
        for pattern, vendor in MX_VENDORS.items():
            if pattern in host:
                result["email_provider"] = vendor
                if vendor == "microsoft_365":
                    result["has_microsoft_365"] = True
                elif vendor == "google_workspace":
                    result["has_google_workspace"] = True
                if vendor not in result["vendors_detected"]:
                    result["vendors_detected"].append(vendor)
                break
        if result["email_provider"]:
            break

    # TXT records (SPF + DMARC)
    txt_records = []
    try:
        answers = resolver.resolve(domain, "TXT")
        txt_records = [str(r).strip('"') for r in answers]
    except Exception:
        pass

    # SPF parsing
    spf_record = next((r for r in txt_records if r.startswith("v=spf1")), None)
    if spf_record:
        result["_dns_raw"]["spf"] = spf_record
        includes = [m.replace("include:", "") for m in spf_record.split() if m.startswith("include:")]
        result["spf_includes_count"] = len(includes)

        for inc in includes:
            for pattern, (vendor, category) in SPF_VENDORS.items():
                if pattern in inc:
                    if vendor not in result["vendors_detected"]:
                        result["vendors_detected"].append(vendor)
                    if category == "marketing" and vendor not in result["marketing_tools"]:
                        result["marketing_tools"].append(vendor)
                    elif category == "security" and vendor not in result["security_tools"]:
                        result["security_tools"].append(vendor)
                    elif category == "email_delivery" and vendor not in result["email_delivery_tools"]:
                        result["email_delivery_tools"].append(vendor)
                    if vendor == "microsoft_365":
                        result["has_microsoft_365"] = True
                        result["email_provider"] = result["email_provider"] or "microsoft_365"
                    elif vendor == "google_workspace":
                        result["has_google_workspace"] = True
                        result["email_provider"] = result["email_provider"] or "google_workspace"

    # DMARC
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc_raw = str(list(answers)[0]).strip('"')
        result["_dns_raw"]["dmarc"] = dmarc_raw
        for part in dmarc_raw.split(";"):
            part = part.strip()
            if part.startswith("p="):
                result["dmarc_policy"] = part[2:]
    except Exception:
        pass

    # CRM detection via TXT verification records
    CRM_TXT_PATTERNS = {
        "salesforce-": "salesforce",
        "pardot": "salesforce_pardot",
        "hubspot": "hubspot",
        "zoho-verification": "zoho_crm",
        "pipedrive-verification": "pipedrive",
        "freshdesk-verification": "freshworks",
        "freshsales-verification": "freshworks",
        "msdynamics": "dynamics_365",
    }
    # Non-CRM domain verifications — tracked separately
    DOMAIN_VERIFICATION_PATTERNS = {
        "MS=ms": "microsoft",
        "atlassian-domain-verification": "atlassian",
        "apple-domain-verification": "apple_business",
        "facebook-domain-verification": "meta_business",
        "teamviewer-sso-verification": "teamviewer",
        "docusign": "docusign",
        "slack-domain-verification": "slack",
        "adobe-sign-verification": "adobe_sign",
        "stripe-verification": "stripe",
        "notion-domain-verification": "notion",
    }
    crm_txt_hits = []
    domain_verifications = []
    for txt in txt_records:
        txt_lower = txt.lower()
        for pattern, crm in CRM_TXT_PATTERNS.items():
            if txt_lower.startswith(pattern.lower()):
                if crm not in crm_txt_hits:
                    crm_txt_hits.append(crm)
        for pattern, service in DOMAIN_VERIFICATION_PATTERNS.items():
            if txt_lower.startswith(pattern.lower()):
                if service not in domain_verifications:
                    domain_verifications.append(service)
    result["domain_verifications"] = domain_verifications

    # CRM detection via CNAME probing
    CRM_CNAME_TARGETS = {
        ".force.com": "salesforce",
        ".salesforce.com": "salesforce",
        ".my.salesforce.com": "salesforce",
        ".salesforce-sites.com": "salesforce",
        ".pardot.com": "salesforce_pardot",
        ".hubspot.com": "hubspot",
        ".hubspotpagebuilder.com": "hubspot",
        ".hs-sites.com": "hubspot",
        ".crm.dynamics.com": "dynamics_365",
        ".dynamics.com": "dynamics_365",
        ".zoho.com": "zoho_crm",
        ".zoho.eu": "zoho_crm",
        ".pipedrive.com": "pipedrive",
        ".freshworks.com": "freshworks",
        ".freshdesk.com": "freshworks",
        ".freshsales.io": "freshworks",
        ".zendesk.com": "zendesk",
        ".intercom.io": "intercom",
        ".activehosted.com": "activecampaign",
        ".infusionsoft.com": "keap",
        ".myfreshworks.com": "freshworks",
        ".copper.com": "copper",
    }
    crm_probes = ["crm", "portal", "support", "help", "helpdesk", "service", "tickets", "kb", "info"]
    crm_cname_hits = {}
    for sub in crm_probes:
        try:
            answers = resolver.resolve(f"{sub}.{domain}", "CNAME")
            target = str(list(answers)[0]).rstrip(".").lower()
            for suffix, crm in CRM_CNAME_TARGETS.items():
                if target.endswith(suffix):
                    if crm not in crm_cname_hits:
                        crm_cname_hits[crm] = []
                    crm_cname_hits[crm].append(f"{sub} → {target}")
                    break
        except Exception:
            pass

    # Merge CRM signals (CNAME > TXT > SPF for priority)
    crm_all = list(dict.fromkeys(list(crm_cname_hits.keys()) + crm_txt_hits))
    # Also check SPF-detected CRM vendors
    spf_crms = [v for v in ["salesforce", "hubspot", "zoho"] if v in result["vendors_detected"] and v not in crm_all]
    crm_all.extend(spf_crms)

    if crm_all:
        result["crm_detected"] = crm_all[0] if len(crm_all) == 1 else crm_all
        result["_dns_raw"]["crm_signals"] = {
            "txt_verification": crm_txt_hits,
            "cname_probes": {k: v for k, v in crm_cname_hits.items()},
            "spf_hints": spf_crms,
        }
        for crm in crm_all:
            if crm not in result["vendors_detected"]:
                result["vendors_detected"].append(crm)

    # NS records
    try:
        answers = resolver.resolve(domain, "NS")
        ns_hosts = [str(r).rstrip(".").lower() for r in answers]
        result["_dns_raw"]["ns"] = ns_hosts
        for host in ns_hosts:
            for pattern, vendor in NS_VENDORS.items():
                if pattern in host:
                    result["dns_provider"] = vendor
                    if vendor not in result["vendors_detected"]:
                        result["vendors_detected"].append(vendor)
                    break
            if result["dns_provider"]:
                break
    except Exception:
        pass

    # CNAME checks for M365 services
    m365_cnames = ["autodiscover", "lyncdiscover", "sip", "enterpriseregistration"]
    m365_cname_hits = []
    for sub in m365_cnames:
        try:
            answers = resolver.resolve(f"{sub}.{domain}", "CNAME")
            target = str(list(answers)[0]).rstrip(".").lower()
            if "outlook.com" in target or "microsoft.com" in target or "lync.com" in target:
                m365_cname_hits.append(sub)
        except Exception:
            pass

    if m365_cname_hits:
        result["has_microsoft_365"] = True
        result["email_provider"] = result["email_provider"] or "microsoft_365"
        if "microsoft_365" not in result["vendors_detected"]:
            result["vendors_detected"].append("microsoft_365")
        result["_dns_raw"]["m365_cnames"] = m365_cname_hits

    # Microsoft Teams detection via SRV records + CNAME signals
    teams_signals = []
    # SRV: _sipfederationtls._tcp → sipfed.online.lync.com (Teams federation)
    for srv_name in ["_sipfederationtls._tcp", "_sip._tls"]:
        try:
            answers = resolver.resolve(f"{srv_name}.{domain}", "SRV")
            target = str(list(answers)[0]).rstrip(".").lower()
            if "lync.com" in target or "teams.microsoft.com" in target:
                teams_signals.append(srv_name)
        except Exception:
            pass
    # CNAME: lyncdiscover → webdir.online.lync.com (already checked above)
    if "lyncdiscover" in m365_cname_hits:
        teams_signals.append("lyncdiscover")
    if "sip" in m365_cname_hits:
        teams_signals.append("sip")
    if teams_signals:
        result["has_microsoft_teams"] = True
        if "microsoft_teams" not in result["vendors_detected"]:
            result["vendors_detected"].append("microsoft_teams")
        result["_dns_raw"]["teams_signals"] = teams_signals

    # Azure service detection via CNAME probing
    AZURE_CNAME_TARGETS = {
        ".azurewebsites.net": "azure_app_service",
        ".azure-api.net": "azure_api_management",
        ".cloudapp.azure.com": "azure_vm",
        ".trafficmanager.net": "azure_traffic_manager",
        ".blob.core.windows.net": "azure_blob_storage",
        ".azureedge.net": "azure_cdn",
        ".database.windows.net": "azure_sql",
        ".redis.cache.windows.net": "azure_redis",
        ".servicebus.windows.net": "azure_service_bus",
        ".azurecontainer.io": "azure_container",
        ".azurefd.net": "azure_front_door",
        ".azure-devices.net": "azure_iot_hub",
        ".cognitiveservices.azure.com": "azure_cognitive",
        ".search.windows.net": "azure_search",
        ".vault.azure.net": "azure_key_vault",
        ".azurecr.io": "azure_container_registry",
        ".azurestaticapps.net": "azure_static_web_apps",
        ".powerappsportals.com": "azure_power_apps",
        ".microsoftcrmportals.com": "dynamics_365_online",
        ".crm4.dynamics.com": "dynamics_365_online",
        ".sharepoint.com": "sharepoint_online",
        "login.microsoftonline.com": "azure_ad",
        ".msappproxy.net": "azure_ad_app_proxy",
        ".azurewebsites.windows.net": "azure_app_service",
        ".scm.azurewebsites.net": "azure_app_service",
        ".azuremicroservices.io": "azure_spring_apps",
    }
    azure_probes = ["www", "api", "app", "portal", "login", "sts", "adfs", "fs", "mail", "remote", "vpn", "intranet"]
    azure_cname_raw = {}
    for sub in azure_probes:
        try:
            answers = resolver.resolve(f"{sub}.{domain}", "CNAME")
            target = str(list(answers)[0]).rstrip(".").lower()
            for az_suffix, az_service in AZURE_CNAME_TARGETS.items():
                if target.endswith(az_suffix):
                    if az_service not in result["azure_services"]:
                        result["azure_services"].append(az_service)
                    azure_cname_raw[sub] = {"target": target, "service": az_service}
                    break
        except Exception:
            pass

    # Also check A/CNAME for the bare domain
    try:
        answers = resolver.resolve(domain, "CNAME")
        target = str(list(answers)[0]).rstrip(".").lower()
        for az_suffix, az_service in AZURE_CNAME_TARGETS.items():
            if target.endswith(az_suffix):
                if az_service not in result["azure_services"]:
                    result["azure_services"].append(az_service)
                azure_cname_raw["@"] = {"target": target, "service": az_service}
                break
    except Exception:
        pass

    if result["azure_services"]:
        if "azure" not in result["vendors_detected"]:
            result["vendors_detected"].append("azure")
        result["_dns_raw"]["azure_cnames"] = azure_cname_raw

    # Email security score (0-10)
    score = 0
    if spf_record:
        score += 3
    if result["dmarc_policy"]:
        score += 2
        if result["dmarc_policy"] == "reject":
            score += 2
        elif result["dmarc_policy"] == "quarantine":
            score += 1
    if result["security_tools"]:
        score += 2
    if result["has_microsoft_365"] or result["has_google_workspace"]:
        score += 1  # managed email = baseline security
    result["email_security_score"] = min(score, 10)

    return result


# ---------------------------------------------------------------------------
# SSL / Certificate Transparency layer
# ---------------------------------------------------------------------------

async def detect_ssl(domain: str) -> dict:
    """Layer 2: SSL Certificate Transparency log analysis."""
    if not HAS_HTTPX:
        return {"error": "httpx not installed. Run: pip install httpx"}

    result = {
        "subdomains_found": 0,
        "subdomains": [],
        "erp_signals": [],
        "has_legacy_erp": False,
        "has_dynamics_365": False,
        "services_detected": {},
        "_ssl_raw": {},
    }

    certs = None
    last_error = None
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            for attempt in range(3):
                try:
                    resp = await client.get(
                        f"https://crt.sh/?q=%25.{domain}&output=json",
                        headers={"User-Agent": "TechDetect/1.0 (+https://github.com/promptgtm-shared/techdetect)"},
                    )
                    if resp.status_code == 200 and resp.text.strip().startswith("["):
                        certs = resp.json()
                        break
                    last_error = f"crt.sh returned {resp.status_code} (attempt {attempt+1})"
                except Exception as e:
                    last_error = f"{type(e).__name__}: {e} (attempt {attempt+1})"
                if attempt < 2:
                    await asyncio.sleep(2 ** attempt)
    except Exception as e:
        last_error = str(e)

    if certs is None:
        err = last_error or "crt.sh fetch failed"
        result["_ssl_raw"]["error"] = err
        result["ssl_error"] = err
        print(f"  [ssl] {domain}: crt.sh unavailable ({err})", file=sys.stderr)
        return result

    # Extract unique subdomains
    seen = set()
    for cert in certs:
        for field in ["common_name", "name_value"]:
            names = cert.get(field, "")
            for name in names.split("\n"):
                name = name.strip().lower().replace("*.", "")
                if name.endswith(f".{domain}") and name != domain:
                    prefix = name.replace(f".{domain}", "")
                    if "." not in prefix and prefix not in seen:
                        seen.add(prefix)

    result["subdomains"] = sorted(seen)
    result["subdomains_found"] = len(seen)

    # Match subdomains against known patterns
    def _match(sub, vendor, category):
        if category == "erp":
            if vendor not in result["erp_signals"]:
                result["erp_signals"].append(vendor)
        if vendor not in result.get("services_detected", {}):
            result["services_detected"][vendor] = category

    for sub in seen:
        # Prefix patterns (longer, safe with startswith)
        for pattern, (vendor, category) in SUBDOMAIN_PATTERNS_PREFIX.items():
            if sub.startswith(pattern):
                _match(sub, vendor, category)
        # Exact/separator patterns (short, only exact or with - / . separator)
        for pattern, (vendor, category) in SUBDOMAIN_PATTERNS_EXACT.items():
            if sub == pattern or sub.startswith(f"{pattern}-") or sub.startswith(f"{pattern}."):
                _match(sub, vendor, category)

    result["has_legacy_erp"] = any(
        v in result["erp_signals"]
        for v in ["dynamics_nav", "dynamics_ax", "dynamics_gp", "sap", "erp_generic"]
    )
    result["has_dynamics_365"] = "dynamics_365" in result["erp_signals"] or "dynamics_bc" in result["erp_signals"]

    return result


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

async def detect_http(domain: str) -> dict:
    """Layer 3: HTTP header and well-known path analysis."""
    if not HAS_HTTPX:
        return {"error": "httpx not installed. Run: pip install httpx"}

    result = {
        "web_server": None,
        "web_framework": None,
        "cms": None,
        "cms_secondary": [],
        "cdn": None,
        "hosting": None,
        "security_headers": [],
        "_http_raw": {},
    }

    try:
        async with httpx.AsyncClient(
            timeout=8,
            follow_redirects=True,
            verify=False,
            headers={"User-Agent": "TechDetect/1.0 (+https://github.com/promptgtm-shared/techdetect)"},
        ) as client:
            # Main page HEAD request
            try:
                resp = await client.head(f"https://{domain}")
            except Exception:
                try:
                    resp = await client.head(f"http://{domain}")
                except Exception as e:
                    result["_http_raw"]["error"] = str(e)
                    return result

            headers = {k.lower(): v for k, v in resp.headers.items()}
            result["_http_raw"]["status"] = resp.status_code
            result["_http_raw"]["headers"] = dict(resp.headers)

            # Server
            server_header = headers.get("server", "").lower()
            for pattern, name in HTTP_SERVER_MAP.items():
                if pattern in server_header:
                    result["web_server"] = name
                    break
            if not result["web_server"] and server_header:
                result["web_server"] = server_header.split("/")[0]

            # Framework
            powered_by = headers.get("x-powered-by", "").lower()
            if "php" in powered_by:
                result["web_framework"] = "php"
            elif "asp.net" in powered_by:
                result["web_framework"] = "asp.net"
            elif "express" in powered_by:
                result["web_framework"] = "express"
            elif "next.js" in powered_by:
                result["web_framework"] = "nextjs"
            elif powered_by:
                result["web_framework"] = powered_by.split("/")[0]

            # CDN
            for header, vendor in CDN_HEADERS.items():
                if header in headers:
                    if vendor:
                        result["cdn"] = vendor
                    break

            # Hosting hints
            if "x-amz" in str(headers):
                result["hosting"] = "aws"
            elif "x-azure" in str(headers):
                result["hosting"] = "azure"
            elif "x-goog" in str(headers):
                result["hosting"] = "google_cloud"

            # Security headers
            sec_headers = [
                ("strict-transport-security", "HSTS"),
                ("content-security-policy", "CSP"),
                ("x-frame-options", "X-Frame-Options"),
                ("x-content-type-options", "X-Content-Type-Options"),
                ("permissions-policy", "Permissions-Policy"),
                ("referrer-policy", "Referrer-Policy"),
            ]
            for header, label in sec_headers:
                if header in headers:
                    result["security_headers"].append(label)

            # Platform-specific headers
            if "x-shopify-stage" in headers:
                result["cms"] = "shopify"
            elif any(h.startswith("x-wix") for h in headers):
                result["cms"] = "wix"
            elif "x-drupal" in str(headers):
                result["cms"] = "drupal"

            # Body-based CMS detection (more reliable than path probing)
            cms_detected = []
            try:
                body_resp = await client.get(f"https://{domain}", follow_redirects=True)
                body = body_resp.text.lower()
                # Webflow signature
                if "data-wf-page" in body or "data-wf-site" in body or "webflow.com" in body:
                    cms_detected.append("webflow")
                # WordPress signature (real markers, not just /wp-* paths which Cloudflare may 403)
                if "/wp-content/" in body or "/wp-includes/" in body or 'content="wordpress' in body:
                    cms_detected.append("wordpress")
                # Other CMS signatures
                if 'content="hubspot' in body or "hs-scripts.com" in body:
                    cms_detected.append("hubspot_cms")
                if "framer.com" in body and 'content="framer' in body:
                    cms_detected.append("framer")
                if "ghost.io" in body or 'content="ghost' in body:
                    cms_detected.append("ghost")
                if "contentful.com" in body:
                    cms_detected.append("contentful")
            except Exception:
                pass

            if cms_detected:
                if not result["cms"]:
                    result["cms"] = cms_detected[0]
                result["cms_secondary"] = cms_detected[1:] if len(cms_detected) > 1 else []

    except Exception as e:
        result["_http_raw"]["error"] = str(e)

    return result


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

async def detect(domain: str, layers: list[str] | None = None) -> dict:
    """Run all requested detection layers for a domain."""
    domain = domain.strip().lower()
    if domain.startswith("http"):
        domain = urlparse(domain).hostname or domain
    domain = domain.replace("www.", "")

    available_layers = {
        "dns": detect_dns,
        "ssl": detect_ssl,
        "http": detect_http,
    }

    if layers is None:
        layers = list(available_layers.keys())

    # Check dependencies
    if not HAS_DNSPYTHON and "dns" in layers:
        print("Warning: dnspython not installed. DNS layer disabled. Run: pip install dnspython", file=sys.stderr)
        layers = [l for l in layers if l != "dns"]
    if not HAS_HTTPX and ("ssl" in layers or "http" in layers):
        print("Warning: httpx not installed. SSL/HTTP layers disabled. Run: pip install httpx", file=sys.stderr)
        layers = [l for l in layers if l not in ("ssl", "http")]

    tasks = {name: available_layers[name](domain) for name in layers if name in available_layers}
    results = {}
    for name, coro in tasks.items():
        try:
            results[name] = await coro
        except Exception as e:
            results[name] = {"error": str(e)}

    # Merge into flat output
    output = {
        "domain": domain,
        "detected_at": datetime.now(timezone.utc).isoformat(),
        "layers_used": layers,
    }

    # DNS fields
    dns_data = results.get("dns", {})
    output["email_provider"] = dns_data.get("email_provider")
    output["has_microsoft_365"] = dns_data.get("has_microsoft_365", False)
    output["has_microsoft_teams"] = dns_data.get("has_microsoft_teams", False)
    output["has_google_workspace"] = dns_data.get("has_google_workspace", False)
    output["mx_records"] = dns_data.get("mx_records", [])
    output["dns_provider"] = dns_data.get("dns_provider")
    output["azure_services"] = dns_data.get("azure_services", [])
    output["crm_detected"] = dns_data.get("crm_detected")
    output["domain_verifications"] = dns_data.get("domain_verifications", [])
    output["marketing_tools"] = dns_data.get("marketing_tools", [])
    output["security_tools"] = dns_data.get("security_tools", [])
    output["email_delivery_tools"] = dns_data.get("email_delivery_tools", [])
    output["dmarc_policy"] = dns_data.get("dmarc_policy")
    output["email_security_score"] = dns_data.get("email_security_score", 0)

    # SSL fields
    ssl_data = results.get("ssl", {})
    output["subdomains_found"] = ssl_data.get("subdomains_found", 0)
    output["subdomains"] = ssl_data.get("subdomains", [])
    if ssl_data.get("ssl_error"):
        output["ssl_error"] = ssl_data["ssl_error"]
    output["erp_signals"] = ssl_data.get("erp_signals", [])
    output["has_legacy_erp"] = ssl_data.get("has_legacy_erp", False)
    output["has_dynamics_365"] = ssl_data.get("has_dynamics_365", False)
    output["services_detected"] = ssl_data.get("services_detected", {})

    # HTTP fields
    http_data = results.get("http", {})
    output["web_server"] = http_data.get("web_server")
    output["web_framework"] = http_data.get("web_framework")
    output["cms"] = http_data.get("cms")
    output["cms_secondary"] = http_data.get("cms_secondary", [])
    output["cdn"] = http_data.get("cdn")
    output["hosting"] = http_data.get("hosting")
    output["security_headers"] = http_data.get("security_headers", [])

    # Aggregated fields
    all_vendors = list(dns_data.get("vendors_detected", []))
    for v in ssl_data.get("services_detected", {}).keys():
        if v not in all_vendors:
            all_vendors.append(v)
    if http_data.get("cms") and http_data["cms"] not in all_vendors:
        all_vendors.append(http_data["cms"])
    for cms_extra in http_data.get("cms_secondary", []):
        if cms_extra not in all_vendors:
            all_vendors.append(cms_extra)
    if http_data.get("cdn") and http_data["cdn"] not in all_vendors:
        all_vendors.append(http_data["cdn"])
    output["vendors_detected"] = all_vendors

    # Tech fit score (example: ICP weighting for M365 + legacy ERP shops)
    m365 = 2 if output["has_microsoft_365"] else 0
    erp = 3 if output["has_legacy_erp"] or output["has_dynamics_365"] else 0
    output["tech_fit_score"] = m365 + erp

    # Summary
    parts = []
    if output["has_microsoft_365"]:
        parts.append("Microsoft 365")
    elif output["has_google_workspace"]:
        parts.append("Google Workspace")
    elif output["email_provider"]:
        parts.append(output["email_provider"].replace("_", " ").title())
    # Email security gateway (if different from provider)
    if output["email_provider"] and output["email_provider"] not in ("microsoft_365", "google_workspace"):
        parts.append(output["email_provider"].replace("_", " ").title())
    if output["azure_services"]:
        parts.append("Azure (" + ", ".join(s.replace("azure_", "").replace("_", " ").title() for s in output["azure_services"]) + ")")
    # CRM
    crm = output.get("crm_detected")
    if crm:
        crm_list = crm if isinstance(crm, list) else [crm]
        parts.extend(v.replace("_", " ").title() for v in crm_list)
    parts.extend(v.replace("_", " ").title() for v in output["erp_signals"])
    if output["cms"]:
        parts.append(output["cms"].title())
    if output["cdn"]:
        parts.append(output["cdn"].replace("_", " ").title())
    parts.extend(v.replace("_", " ").title() for v in output["marketing_tools"])
    output["tech_stack_summary"] = ", ".join(parts) if parts else "No technologies detected"

    return output


async def detect_batch(domains: list[str], layers: list[str] | None = None, concurrency: int = 5) -> list[dict]:
    """Process multiple domains with concurrency limit."""
    sem = asyncio.Semaphore(concurrency)
    results = []

    async def _run(d):
        async with sem:
            try:
                r = await detect(d, layers)
            except Exception as e:
                r = {"domain": d, "error": str(e)}
            results.append(r)
            print(f"  [{len(results)}/{len(domains)}] {d} — {r.get('tech_stack_summary', r.get('error', '?'))}", file=sys.stderr)

    await asyncio.gather(*[_run(d) for d in domains])
    return sorted(results, key=lambda r: r.get("domain", ""))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="TechDetect — Detect tech stack from DNS, SSL, and HTTP signals.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python techdetect.py clay.com
  python techdetect.py clay.com --layers dns
  python techdetect.py clay.com --layers dns,ssl --format full
  python techdetect.py domains.txt --output results.json
  python techdetect.py domains.txt --output results.csv --layers dns
        """,
    )
    parser.add_argument("target", help="Domain name or file with domains (one per line)")
    parser.add_argument("--layers", default="dns,ssl,http", help="Comma-separated layers: dns,ssl,http (default: all)")
    parser.add_argument("--output", "-o", help="Output file (.json or .csv)")
    parser.add_argument("--format", choices=["flat", "full"], default="flat", help="Output format (default: flat)")
    parser.add_argument("--concurrency", type=int, default=5, help="Max concurrent domains (default: 5)")
    parser.add_argument("--no-raw", action="store_true", help="Exclude raw DNS/SSL/HTTP data from output")

    args = parser.parse_args()
    layers = [l.strip() for l in args.layers.split(",")]

    # Determine if target is a file or single domain
    target_path = Path(args.target)
    if target_path.exists() and target_path.is_file():
        domains = [line.strip() for line in target_path.read_text().splitlines() if line.strip() and not line.startswith("#")]
        print(f"Processing {len(domains)} domains...", file=sys.stderr)
        results = asyncio.run(detect_batch(domains, layers, args.concurrency))
    else:
        results = [asyncio.run(detect(args.target, layers))]

    # Strip raw data if requested
    if args.no_raw:
        for r in results:
            for key in list(r.keys()):
                if key.startswith("_"):
                    del r[key]

    # Output
    if args.output:
        out_path = Path(args.output)
        if out_path.suffix == ".csv":
            flat_keys = [
                "domain", "email_provider", "has_microsoft_365", "has_google_workspace",
                "dns_provider", "dmarc_policy", "email_security_score",
                "marketing_tools", "security_tools", "erp_signals",
                "has_legacy_erp", "has_dynamics_365", "subdomains_found",
                "web_server", "cms", "cdn", "hosting", "tech_fit_score",
                "tech_stack_summary", "vendors_detected",
            ]
            with open(out_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=flat_keys, extrasaction="ignore")
                writer.writeheader()
                for r in results:
                    row = {}
                    for k in flat_keys:
                        v = r.get(k, "")
                        if isinstance(v, list):
                            v = "; ".join(str(x) for x in v)
                        elif isinstance(v, dict):
                            v = json.dumps(v)
                        row[k] = v
                    writer.writerow(row)
            print(f"Written to {out_path}", file=sys.stderr)
        else:
            out_path.write_text(json.dumps(results if len(results) > 1 else results[0], indent=2, default=str))
            print(f"Written to {out_path}", file=sys.stderr)
    else:
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2, default=str))


if __name__ == "__main__":
    main()
