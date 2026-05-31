import requests
from rich.console import Console
from rich.panel import Panel
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

console = Console()

# Pages that are intentionally public - skip these
PUBLIC_PAGES = [
    "setup.php", "about.php", "phpinfo.php",
    "logout", "login", "register"
]

PROTECTED_PATHS = [
    "/admin",
    "/admin/dashboard",
    "/admin/users",
    "/admin/settings",
    "/dashboard",
    "/profile",
    "/account",
    "/settings",
    "/user/profile",
    "/api/users",
    "/api/admin",
    "/manage",
    "/control",
    "/panel",
    "/moderator",
    "/private",
    "/secure",
    "/members",
    "/internal",
]

def is_protected(resp):
    body   = resp.text.lower()
    status = resp.status_code

    login_signals = [
        "login", "sign in", "signin",
        "please log in", "unauthorized",
        "access denied", "not authorized",
        "authentication required"
    ]

    if status in (401, 403):
        return True
    if any(s in body for s in login_signals):
        return True
    return False

def is_accessible(resp):
    body   = resp.text.lower()
    status = resp.status_code

    success_signals = [
        "dashboard", "welcome", "admin",
        "settings", "profile", "logout",
        "manage", "control panel"
    ]

    if status == 200 and any(s in body for s in success_signals):
        return True
    return False

def run_auth_tester(target, auth_session):
    console.print("\n[cyan]  Testing authentication - checking protected pages...[/cyan]")
    findings = []

    unauth_session = requests.Session()
    unauth_session.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
    })

    # Also crawl for links on the site
    try:
        resp = auth_session.get(target, timeout=10)
        soup = BeautifulSoup(resp.text, "html.parser")
        for a in soup.find_all("a", href=True):
            href = urljoin(target, a["href"])
            if urlparse(href).netloc == urlparse(target).netloc:
                path = urlparse(href).path
                if path and path not in PROTECTED_PATHS:
                    PROTECTED_PATHS.append(path)
    except Exception:
        pass

    for path in PROTECTED_PATHS:
        url = target.rstrip("/") + path

        # Skip known public pages
        if any(pub in url.lower() for pub in PUBLIC_PAGES):
            continue

        try:
            auth_resp   = auth_session.get(url,   timeout=8, allow_redirects=True)
            unauth_resp = unauth_session.get(url,  timeout=8, allow_redirects=True)

            auth_accessible   = is_accessible(auth_resp)
            unauth_accessible = is_accessible(unauth_resp)
            should_be_protected = is_protected(unauth_resp)

            if unauth_accessible and not should_be_protected:
                finding = {
                    "vuln_type":  "broken_auth",
                    "url":        url,
                    "input":      "none",
                    "payload":    "no credentials",
                    "confidence": "high",
                    "evidence":   "Protected page accessible without authentication - confirms broken access control",
                    "response":   unauth_resp.text[:150]
                }
                findings.append(finding)
                console.print(Panel(
                    "[red]FOUND: BROKEN AUTHENTICATION[/red]\n"
                    "URL:        " + url + "\n"
                    "Input:      none\n"
                    "Payload:    no credentials\n"
                    "Confidence: high\n"
                    "Evidence:   Page accessible without login!",
                    border_style="red",
                    width=70
                ))

        except Exception:
            continue

    if not findings:
        console.print("[green]  Auth test: all protected pages require login [/green]")

    console.print("[cyan]  Auth test complete - found " + str(len(findings)) + " issues[/cyan]")
    return findings
