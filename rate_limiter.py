import requests
import time
from rich.console import Console
from rich.panel import Panel

console = Console()

def run_rate_limit_test(target, session):
    console.print("\n[cyan]  Testing rate limiting...[/cyan]")
    findings = []

    # Test endpoints
    test_endpoints = [
        target.rstrip("/") + "/login",
        target.rstrip("/") + "/signin",
        target.rstrip("/") + "/api/Users/login",
        target.rstrip("/") + "/rest/user/login",
        target.rstrip("/") + "/api/login",
    ]

    for endpoint in test_endpoints:
        try:
            # Check endpoint exists
            check = session.get(endpoint, timeout=5)
            if check.status_code == 404:
                continue

            console.print("[dim]  Testing rate limit on: " + endpoint + "[/dim]")

            status_codes  = []
            blocked       = False
            block_at      = 0

            # Send 20 rapid requests
            for i in range(20):
                try:
                    resp = session.post(
                        endpoint,
                        data={"username": "test", "password": "wrongpassword"},
                        json={"email": "test@test.com", "password": "wrongpassword"},
                        timeout=5
                    )
                    status_codes.append(resp.status_code)

                    # Check if blocked
                    body = resp.text.lower()
                    block_signals = [
                        "too many requests",
                        "rate limit",
                        "blocked",
                        "try again later",
                        "throttle",
                        "429",
                        "slow down",
                    ]

                    if resp.status_code == 429 or any(s in body for s in block_signals):
                        blocked   = True
                        block_at  = i + 1
                        break

                except Exception:
                    continue

            if not blocked:
                # Rate limiting NOT working — vulnerability!
                finding = {
                    "vuln_type":  "no_rate_limit",
                    "url":        endpoint,
                    "input":      "login form",
                    "payload":    "20 rapid requests",
                    "confidence": "high",
                    "evidence":   "No rate limiting detected — " + str(len(status_codes)) + " requests sent without being blocked. Brute force attacks possible!",
                    "response":   str(status_codes)
                }
                findings.append(finding)
                console.print(Panel(
                    "[red]FOUND: NO RATE LIMITING[/red]\n"
                    "URL:        " + endpoint + "\n"
                    "Input:      login form\n"
                    "Requests:   20 sent without block\n"
                    "Confidence: high\n"
                    "Evidence:   Brute force attacks possible!",
                    border_style="red",
                    width=70
                ))
            else:
                console.print("[green]  Rate limiting works — blocked after " + str(block_at) + " requests ✓[/green]")

        except Exception:
            continue

    if not findings:
        console.print("[green]  Rate limit test: all endpoints properly protected ✓[/green]")

    console.print("[cyan]  Rate limit test complete — found " + str(len(findings)) + " issues[/cyan]")
    return findings
