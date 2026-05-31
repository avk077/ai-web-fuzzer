import requests
import sys
import time
import argparse
import sys as _sys
from rich.console import Console
from rich.panel import Panel
from crawler import crawl
from crawler_js import crawl_js
from payload_generator import generate_payloads, generate_blind_sqli_payloads
from http_sender import inject_payload
from response_analyzer import analyze_response, detect_blind_sqli
from reporter import save_report
from juiceshop_api import test_juiceshop_api
from brute_force import run_brute_force
from auth_tester import run_auth_tester
from rate_limiter import run_rate_limit_test

console    = Console()
VULN_TYPES = ["sqli", "xss", "time_sqli", "ssti",
              "open_redirect", "ssrf", "path_traversal", "cmd_injection"]
USE_WAF    = False

def banner():
    console.print()
    console.print("[bold cyan]  ╔═══════════════════════════════════════════════════════════════╗[/bold cyan]")
    console.print("[bold cyan]  ║                                                               ║[/bold cyan]")
    console.print("[bold cyan]  ║   █████╗ ██╗    ██╗    ██╗    ██╗███████╗██████╗             ║[/bold cyan]")
    console.print("[bold cyan]  ║  ██╔══██╗██║    ██║    ██║    ██║██╔════╝██╔══██╗            ║[/bold cyan]")
    console.print("[bold cyan]  ║  ███████║██║    ██║    ██║ █╗ ██║█████╗  ██████╔╝            ║[/bold cyan]")
    console.print("[bold cyan]  ║  ██╔══██║██║    ╚═╝    ██║███╗██║██╔══╝  ██╔══██╗            ║[/bold cyan]")
    console.print("[bold cyan]  ║  ██║  ██║██║    ██╗    ╚███╔███╔╝███████╗██████╔╝            ║[/bold cyan]")
    console.print("[bold cyan]  ║  ╚═╝  ╚═╝╚═╝    ╚═╝     ╚══╝╚══╝╚══════╝╚═════╝             ║[/bold cyan]")
    console.print("[bold cyan]  ║                                                               ║[/bold cyan]")
    console.print("[bold cyan]  ║  ███████╗██╗   ██╗███████╗███████╗███████╗██████╗            ║[/bold cyan]")
    console.print("[bold cyan]  ║  ██╔════╝██║   ██║╚══███╔╝╚══███╔╝██╔════╝██╔══██╗           ║[/bold cyan]")
    console.print("[bold cyan]  ║  █████╗  ██║   ██║  ███╔╝   ███╔╝ █████╗  ██████╔╝           ║[/bold cyan]")
    console.print("[bold cyan]  ║  ██╔══╝  ██║   ██║ ███╔╝   ███╔╝  ██╔══╝  ██╔══██╗           ║[/bold cyan]")
    console.print("[bold cyan]  ║  ██║     ╚██████╔╝███████╗███████╗███████╗██║  ██║            ║[/bold cyan]")
    console.print("[bold cyan]  ║  ╚═╝      ╚═════╝ ╚══════╝╚══════╝╚══════╝╚═╝  ╚═╝           ║[/bold cyan]")
    console.print("[bold cyan]  ║                                                               ║[/bold cyan]")
    console.print("[bold cyan]  ╠═══════════════════════════════════════════════════════════════╣[/bold cyan]")
    console.print("[bold cyan]  ║[/bold cyan]  [dim]                    Authorized Use Only[/dim]          [bold cyan]║[/bold cyan]")
    console.print("[bold cyan]  ╚═══════════════════════════════════════════════════════════════╝[/bold cyan]")
    console.print()
    console.print("[bold cyan]  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold cyan]")
    console.print()
    console.print()
    console.print("[bold cyan]  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold cyan]")
    console.print("[bold cyan]  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold cyan]")
    console.print()

def update_bar(completed, total, findings):
    percent = int((completed / total) * 100) if total > 0 else 0
    filled  = int(percent / 4)
    empty   = 25 - filled
    bar     = "█" * filled + "░" * empty
    line    = "  Progress: [" + bar + "] " + str(percent) + "%  |  Found: " + str(findings) + " vulns"
    print("\r" + line + "          ", end="", flush=True)

def show_final_bar(elapsed, findings_count):
    mins = int(elapsed // 60)
    secs = int(elapsed % 60)
    bar  = "█" * 25
    _sys.stdout.write("\r" + " " * 80 + "\r")
    _sys.stdout.flush()
    console.print()
    console.print("[bold cyan]  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold cyan]")
    console.print("[bold cyan]  Progress : [" + bar + "] 100%[/bold cyan]")
    console.print("[bold cyan]  Time     : " + str(mins) + "m " + str(secs) + "s[/bold cyan]")
    console.print("[bold red]  Found    : " + str(findings_count) + " vulnerabilities[/bold red]")
    console.print("[bold cyan]  Status   : Scan complete![/bold cyan]")
    console.print("[bold cyan]  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold cyan]")
    console.print()

def is_javascript_site(url, session):
    try:
        resp = session.get(url, timeout=10)
        body = resp.text.lower()
        js_signals = [
            "ng-app", "ngapp", "react", "vue.js",
            "__next_data__", "nuxt", "ember",
            "backbone", "app.module", "rootscope",
            "angular", "webpack",
        ]
        matched = any(signal in body for signal in js_signals)
        if matched:
            console.print("[cyan]  JavaScript framework detected - using JS crawler[/cyan]")
        else:
            console.print("[cyan]  HTML site detected - using HTML crawler[/cyan]")
        return matched
    except Exception:
        return False

def get_dvwa_session(base_url, security_level="low"):
    s = requests.Session()
    try:
        from bs4 import BeautifulSoup
        login_page = s.get(base_url + "/login.php", timeout=10)
        soup = BeautifulSoup(login_page.text, "html.parser")
        token = soup.find("input", {"name": "user_token"})
        token_val = token["value"] if token else ""
        s.post(base_url + "/login.php", data={
            "username":   "admin",
            "password":   "password",
            "Login":      "Login",
            "user_token": token_val
        })
        s.get(base_url + "/security.php?seclevel=" + security_level)
        console.print("[green]  Logged into DVWA - security level: " + security_level + "[/green]")
    except Exception as e:
        console.print("[yellow]  Login warning: " + str(e) + "[/yellow]")
    return s

def get_juiceshop_session(base_url):
    s = requests.Session()
    try:
        time.sleep(5)
        resp = s.post(base_url + "/rest/user/login", json={
            "email":    "admin@juice-sh.op",
            "password": "admin123"
        }, timeout=15)
        token = resp.json().get("authentication", {}).get("token", "")
        s.headers.update({"Authorization": "Bearer " + token})
        console.print("[green]  Logged into Juice Shop successfully[/green]")
    except Exception as e:
        console.print("[yellow]  Juice Shop login warning: " + str(e) + "[/yellow]")
    return s

def get_generic_session(base_url, login_url, username, password):
    s = requests.Session()
    try:
        from bs4 import BeautifulSoup
        if login_url.startswith("http"):
            full_login_url = login_url
        else:
            full_login_url = base_url.rstrip("/") + "/" + login_url.lstrip("/")
        console.print("[cyan]  Attempting login at: " + full_login_url + "[/cyan]")
        login_page = s.get(full_login_url, timeout=10)
        soup = BeautifulSoup(login_page.text, "html.parser")
        form = soup.find("form")
        data = {}
        if form:
            for inp in form.find_all("input"):
                name  = inp.get("name", "")
                itype = inp.get("type", "text").lower()
                val   = inp.get("value", "")
                if not name:
                    continue
                if itype == "hidden":
                    data[name] = val
                elif itype in ("text", "email"):
                    data[name] = username
                elif itype == "password":
                    data[name] = password
                elif itype == "submit":
                    data[name] = val or "Login"
        if not data:
            data = {"username": username, "password": password, "email": username}
        resp = s.post(full_login_url, data=data, timeout=10)
        if resp.status_code == 200 and any(w in resp.text.lower() for w in ["logout", "dashboard", "welcome", "profile"]):
            console.print("[green]  Login successful![/green]")
        else:
            console.print("[yellow]  Login may have failed - continuing anyway[/yellow]")
    except Exception as e:
        console.print("[yellow]  Login warning: " + str(e) + "[/yellow]")
    return s

def run_blind_sqli(form, auth_session, all_findings, api_count=0):
    try:
        for target_input in form["inputs"]:
            if target_input["type"] in ("hidden", "submit", "button"):
                continue
            already_found = any(
                f["url"]   == form.get("page_url", form["url"]) and
                f["input"] == target_input["name"] and
                f.get("vuln_type") == "blind_sqli"
                for f in all_findings
            )
            if already_found:
                continue
            true_payload  = "1' AND 1=1 -- -"
            false_payload = "1' AND 1=2 -- -"
            true_resp  = inject_payload(form, target_input["name"], true_payload,  auth_session)
            false_resp = inject_payload(form, target_input["name"], false_payload, auth_session)
            result = detect_blind_sqli(true_resp["body"], false_resp["body"])
            result["payload"]  = true_payload + " vs " + false_payload
            result["url"]      = form.get("page_url", form["url"])
            result["input"]    = target_input["name"]
            result["response"] = "True length: " + str(len(true_resp["body"])) + " | False length: " + str(len(false_resp["body"]))
            if result["vulnerable"]:
                _sys.stdout.write("\r" + " " * 80 + "\r")
                _sys.stdout.flush()
                console.print(Panel(
                    "[red]FOUND: Boolean Blind SQL Injection[/red]\n"
                    "URL:      " + result["url"] + "\n"
                    "Input:    " + target_input["name"] + "\n"
                    "Evidence: " + result["evidence"],
                    border_style="red",
                    width=70
                ))
                all_findings.append(result)
    except Exception:
        pass

def fuzz_target(base_url, auth_session, is_juiceshop=False, is_dvwa=False, api_count=0):
    if is_juiceshop:
        console.print("\n[cyan]  Using JavaScript crawler for Juice Shop...[/cyan]")
        forms = crawl_js(base_url)
    elif is_dvwa:
        console.print("\n[cyan]  Crawling DVWA...[/cyan]")
        forms = crawl(base_url, auth_session)
    elif is_javascript_site(base_url, auth_session):
        console.print("\n[cyan]  Crawling JavaScript site...[/cyan]")
        forms = crawl_js(base_url)
    else:
        console.print("\n[cyan]  Crawling " + base_url + "...[/cyan]")
        forms = crawl(base_url, auth_session)

    total_forms = len(forms)
    console.print("[green]  Found " + str(total_forms) + " attack surfaces[/green]")
    console.print()

    if not forms:
        console.print("[red]  No forms found.[/red]")
        return []

    all_findings  = []
    total_tasks   = total_forms * (len(VULN_TYPES) + 1)
    completed     = 0
    start_time    = time.time()

    update_bar(0, total_tasks, api_count)

    for i, form in enumerate(forms):
        form_num  = str(i + 1) + "/" + str(total_forms)
        page_url  = form.get("page_url", form["url"])

        _sys.stdout.write("\r" + " " * 80 + "\r")
        _sys.stdout.flush()
        console.print("[cyan]  Testing form " + form_num + ": " + page_url + "[/cyan]")

        for vuln_type in VULN_TYPES:
            if vuln_type == "ssti" and "/#/" in page_url:
                continue
            # Skip sqli on Juice Shop crawler forms — already covered by API scan
            if vuln_type == "sqli" and "/#/" in page_url:
                already_in_api = any(f.get("vuln_type") == "sqli" and "/#/" not in f.get("url","") for f in all_findings)
                if already_in_api:
                    continue
            _sys.stdout.write("\r" + " " * 80 + "\r")
            _sys.stdout.flush()
            console.print("  [dim]Testing: " + vuln_type + "[/dim]")
            completed     += 1
            update_bar(completed, total_tasks, len(all_findings) + api_count)
            previous_hint  = ""

            for round_num in range(3):
                try:
                    payloads = generate_payloads(form, vuln_type, previous_hint, USE_WAF)
                except Exception:
                    break

                for target_input in form["inputs"]:
                    if target_input["type"] in ("hidden", "submit", "button"):
                        continue

                    # One finding per vuln_type per page
                    already_found = any(
                        f.get("page_url", f["url"]) == page_url and
                        f.get("vuln_type") == vuln_type
                        for f in all_findings
                    )
                    if already_found:
                        continue

                    found_this_input = False
                    for payload in payloads:
                        if found_this_input:
                            break
                        try:
                            response = inject_payload(form, target_input["name"], payload, auth_session)
                            result   = analyze_response(response, vuln_type, form)
                            if result.get("vulnerable"):
                                _sys.stdout.write("\r" + " " * 80 + "\r")
                                _sys.stdout.flush()
                                result["page_url"] = page_url
                                console.print(Panel(
                                    "[red]FOUND: " + str(result.get("vuln_type", vuln_type)) + "[/red]\n"
                                    "URL:        " + page_url + "\n"
                                    "Input:      " + str(result.get("input", "")) + "\n"
                                    "Payload:    [bold]" + str(result.get("payload", "")) + "[/bold]\n"
                                    "Confidence: " + str(result.get("confidence", "")) + "\n"
                                    "Evidence:   " + str(result.get("evidence", "")),
                                    border_style="red",
                                    width=70
                                ))
                                all_findings.append(result)
                                update_bar(completed, total_tasks, len(all_findings) + api_count)
                                found_this_input = True  # Stop after first finding!
                                break
                            previous_hint = result.get("next_payload_hint", "")
                        except Exception:
                            continue

        completed += 1
        update_bar(completed, total_tasks, len(all_findings) + api_count)
        run_blind_sqli(form, auth_session, all_findings, api_count)

    elapsed = time.time() - start_time
    show_final_bar(elapsed, len(all_findings) + api_count)
    return all_findings

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI Web Fuzzer")
    parser.add_argument("target",                        help="Target URL")
    parser.add_argument("security",  nargs="?",          help="Security level", default="low")
    parser.add_argument("--user",    default="",         help="Username for login")
    parser.add_argument("--pass",    dest="password",    default="", help="Password for login")
    parser.add_argument("--login-url", dest="login_url", default="", help="Login page path")
    parser.add_argument("--brute",   action="store_true", help="Enable brute force")
    parser.add_argument("--no-auth-test", action="store_true", help="Skip auth testing")
    parser.add_argument("--no-rate-test", action="store_true", help="Skip rate limit testing")
    args = parser.parse_args()

    target         = args.target
    security_level = args.security
    username       = args.user
    password       = args.password
    login_url      = args.login_url

    USE_WAF = not ("localhost" in target)

    banner()
    console.print("[cyan]  Target   : " + target + "[/cyan]")
    console.print("[cyan]  Security : " + security_level + "[/cyan]")
    if username:
        console.print("[cyan]  User     : " + username + "[/cyan]")
    console.print()

    is_juiceshop = "3000" in target or "juice" in target.lower()
    is_dvwa      = "8080" in target or "dvwa" in target.lower()

    # Get session
    if is_juiceshop:
        session = get_juiceshop_session(target)
    elif is_dvwa:
        session = get_dvwa_session(target, security_level)
    elif username and login_url:
        session = get_generic_session(target, login_url, username, password)
    else:
        console.print("[cyan]  No login provided - scanning public pages only[/cyan]")
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"})

    # Brute Force
    brute_findings = []
    if args.brute:
        brute_findings = run_brute_force(target, session, login_url)

    # Main Fuzzing first
    if is_juiceshop:
        console.print("\n[cyan]  Testing Juice Shop API endpoints...[/cyan]")
        api_findings  = test_juiceshop_api(target, session)
        from juiceshop_api import test_stored_xss
        api_findings += test_stored_xss(target, session)
        console.print("[green]  API scan found " + str(len(api_findings)) + " vulnerabilities[/green]")
        findings = api_findings
    else:
        findings = fuzz_target(target, session, is_juiceshop=False, is_dvwa=is_dvwa, api_count=0)

    # Rate limit + Auth after fuzzing
    rate_findings = []
    if not args.no_rate_test:
        rate_findings = run_rate_limit_test(target, session)

    auth_findings = []
    if not args.no_auth_test:
        auth_findings = run_auth_tester(target, session)

    all_findings = findings + brute_findings + rate_findings + auth_findings

    console.print(Panel.fit(
        "[bold cyan]Scan complete![/bold cyan]\n"
        "[white]Found [bold red]" + str(len(all_findings)) + "[/bold red] vulnerabilities[/white]",
        border_style="cyan"
    ))
    console.print()
    save_report(all_findings, target)

    if all_findings:
        console.print("[cyan]  Open report: firefox report_*.html[/cyan]")
