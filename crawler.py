import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse

# Pages to never visit during crawl
SKIP_PATHS = [
    "logout", "security.php", "phpinfo",
    "setup.php", "login.php"
]

def crawl(base_url: str, session: requests.Session, max_pages: int = 50) -> list:
    visited    = set()
    targets    = []
    queue      = [base_url, base_url.rstrip("/") + "/index.php"]
    seen_forms = set()

    while queue and len(visited) < max_pages:
        url = queue.pop(0)

        # Skip dangerous pages
        if any(skip in url.lower() for skip in SKIP_PATHS):
            continue

        if url in visited:
            continue
        visited.add(url)

        try:
            resp = session.get(url, timeout=10, allow_redirects=True)
            if resp.status_code != 200:
                continue
            if "login" in resp.url.lower() and "login" not in url.lower():
                continue
        except Exception:
            continue

        soup = BeautifulSoup(resp.text, "html.parser")

        for form in soup.find_all("form"):
            action      = form.get("action", "")
            method      = form.get("method", "get").upper()
            full_action = urljoin(url, action) if action else url

            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                name  = inp.get("name")
                itype = inp.get("type", "text")
                value = inp.get("value", "")
                if name:
                    inputs.append({
                        "name":  name,
                        "type":  itype,
                        "value": value
                    })

            form_key = url + "|" + full_action + "|" + str(sorted([i["name"] for i in inputs]))
            if inputs and form_key not in seen_forms:
                seen_forms.add(form_key)
                targets.append({
                    "url":         full_action,
                    "method":      method,
                    "inputs":      inputs,
                    "page_source": resp.text[:2000],
                    "page_url":    url
                })

        for a in soup.find_all("a", href=True):
            href   = urljoin(url, a["href"])
            parsed = urlparse(href)
            if parsed.netloc == urlparse(base_url).netloc:
                if parsed.scheme in ("http", "https"):
                    clean = parsed.scheme + "://" + parsed.netloc + parsed.path
                    if clean not in visited:
                        if not any(skip in href.lower() for skip in SKIP_PATHS):
                            queue.append(href)

    return targets
