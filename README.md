# AI Web Fuzzer

> An AI-powered web application penetration testing tool that automatically discovers, tests, and reports security vulnerabilities using Google Gemini for intelligent payload generation.

---

## Overview

AI Web Fuzzer is a Python-based security scanner that combines traditional fuzzing techniques with artificial intelligence to perform comprehensive web application vulnerability assessments. It crawls target applications, generates context-aware attack payloads using Gemini AI, analyzes server responses, and produces detailed professional reports.

---

## How It Works

1. **Reconnaissance** — Crawls the target application to discover all forms, input fields, and API endpoints
2. **AI Payload Generation** — Sends form context to Google Gemini which generates targeted attack payloads for each input
3. **Fuzzing** — Injects payloads into every discovered input field via HTTP requests
4. **Response Analysis** — Analyzes server responses using both signature-based detection and Gemini AI to confirm vulnerabilities
5. **Reporting** — Generates a detailed HTML and PDF report with severity ratings, evidence, and remediation context

---

## Vulnerability Detection

| Vulnerability | Detection Method |
|---|---|
| SQL Injection | Error-based signature matching |
| Blind SQL Injection | Boolean-based response comparison |
| Time-based SQL Injection | Response delay measurement |
| Cross-Site Scripting (XSS) | Reflected payload detection |
| Stored XSS | Submit and retrieve verification |
| Server-Side Template Injection | Math evaluation confirmation |
| Command Injection | Output signature detection |
| Path Traversal | File content signature detection |
| SSRF | Internal resource response detection |
| Open Redirect | Location header analysis |
| No Rate Limiting | Rapid request flood testing |
| Broken Authentication | Unauthenticated access verification |

---

## Features

- **AI-powered payloads** — Google Gemini generates context-aware payloads based on form structure, field names, and previous responses
- **WAF bypass** — Automatic WAF evasion techniques including comment insertion, case variation, and URL encoding
- **JavaScript crawler** — Selenium-based crawler handles Angular, React, and other SPA frameworks
- **Multi-target support** — Pre-configured profiles for OWASP Juice Shop and DVWA; generic mode for any web application
- **Smart deduplication** — Prevents duplicate findings across crawled pages and API endpoints
- **Professional reports** — Color-coded HTML and PDF reports with severity ratings, payload evidence, and response snippets
- **Brute force** — Dictionary-based login brute force with automatic form detection
- **Rate limit testing** — Detects missing rate limiting on authentication endpoints
- **Auth testing** — Verifies access control on protected pages

---

## Installation

\`\`\`bash
git clone https://github.com/YOUR_USERNAME/ai-web-fuzzer.git
cd ai-web-fuzzer
python3 -m venv venv
source venv/bin/activate
pip install requests beautifulsoup4 rich fpdf2 python-dotenv selenium google-genai
sudo apt install chromium chromium-driver
\`\`\`

---

## Configuration

\`\`\`bash
cp .env.example .env
nano .env
\`\`\`

Add your Gemini API key — get one free at https://aistudio.google.com

---

## Usage

\`\`\`bash
source venv/bin/activate
python3 main.py http://localhost:3000 high
python3 main.py http://localhost:8080 low
python3 main.py https://target.com high
python3 main.py http://localhost:8080 high --brute
\`\`\`

### Security Levels

| Level | Description |
|---|---|
| `low` | Basic payload set, fast scan |
| `medium` | Extended payloads, moderate depth |
| `high` | Full payload set, WAF bypass, all vulnerability types |

---

## Requirements

- Python 3.8+
- Google Gemini API key (free tier available)
- Chromium + ChromeDriver (for JS crawling)
- Kali Linux or any Debian-based system recommended

---

## Disclaimer

This tool is intended for authorized security testing only. Only use it against systems you own or have explicit written permission to test. Unauthorized use is illegal. The authors are not responsible for any misuse.

---

## License

MIT License
