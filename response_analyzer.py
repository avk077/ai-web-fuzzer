from google import genai
import json
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("GEMINI_API_KEY")
client = genai.Client(api_key=API_KEY)

SQLI_SIGNALS = [
    "sql syntax", "mysql_fetch", "ORA-",
    "you have an error in your sql",
    "warning: mysql", "unclosed quotation",
    "mariadb", "syntax error",
    "sequelize", "sequelizedatabaseerror",
    "sqlite", "sqlite_error", "sqlite3",
    "unexpected token", "invalid input",
    "stack trace", "typeerror", "express"
]

def quick_check(response: dict, vuln_type: str) -> bool:
    body       = response["body"]
    body_lower = body.lower()
    payload    = response.get("payload", "")

    if vuln_type == "sqli":
        return any(sig.lower() in body_lower for sig in SQLI_SIGNALS)

    elif vuln_type == "xss":
        return payload in body

    elif vuln_type == "time_sqli":
        return response.get("timed_out") or response["response_time"] > 4.5

    elif vuln_type == "ssti":
        # ONLY confirm if math was EVALUATED: 49 appears AND template tag is gone
        if "{{7*7}}" in payload and "49" in body and "{{7*7}}" not in body:
            return True
        if "${7*7}" in payload and "49" in body and "${7*7}" not in body:
            return True
        if "<%= 7*7 %>" in payload and "49" in body and "<%= 7*7 %>" not in body:
            return True
        return False

    elif vuln_type == "cmd_injection":
        cmd_signals = ["uid=", "gid=", "root:", "bin/bash", "bin/sh",
                      "command not found", "total 0", "drwx"]
        return any(sig in body_lower for sig in cmd_signals)

    elif vuln_type == "path_traversal":
        path_signals = ["root:x:", "daemon:", "bin/bash", "bin/sh",
                       "[boot loader]", "for 16-bit app support"]
        return any(sig in body_lower for sig in path_signals)

    return False

def get_evidence_message(vuln_type: str, response: dict, quick_hit: bool) -> str:
    if vuln_type == "sqli" and quick_hit:
        return "Database error message exposed in HTTP response - confirms SQL injection vulnerability"
    elif vuln_type == "xss" and quick_hit:
        return "XSS payload reflected back in HTTP response - confirms cross-site scripting vulnerability"
    elif vuln_type == "time_sqli" and response.get("timed_out"):
        return "Server response timed out after " + str(response["response_time"]) + "s - confirms time-based blind SQL injection"
    elif vuln_type == "time_sqli" and response["response_time"] > 4.5:
        return "Response delayed by " + str(response["response_time"]) + " seconds - confirms time-based SQL injection via SLEEP() command"
    elif vuln_type == "ssti" and quick_hit:
        return "Template expression evaluated by server - confirms server-side template injection"
    elif vuln_type == "cmd_injection" and quick_hit:
        return "Command output found in response - confirms command injection vulnerability"
    elif vuln_type == "path_traversal" and quick_hit:
        return "Sensitive file content exposed - confirms path traversal vulnerability"
    elif vuln_type == "blind_sqli" and quick_hit:
        return "Page response changed between true and false conditions - confirms boolean-based blind SQL injection"
    else:
        return "Payload triggered anomalous server response indicating possible vulnerability"

def detect_blind_sqli(true_response: str, false_response: str) -> dict:
    true_len   = len(true_response)
    false_len  = len(false_response)
    difference = abs(true_len - false_len)

    true_lower  = true_response.lower()
    false_lower = false_response.lower()

    content_signals = [
        ("exists", "missing"),
        ("welcome", "invalid"),
        ("success", "error"),
        ("true", "false"),
        ("found", "not found"),
    ]
    for true_sig, false_sig in content_signals:
        if true_sig in true_lower and false_sig in false_lower:
            return {
                "vulnerable": True,
                "confidence": "high",
                "evidence":   "Page content changed between true and false SQL conditions (true shows: " + true_sig + ", false shows: " + false_sig + ") - confirms boolean-based blind SQL injection",
                "vuln_type":  "blind_sqli"
            }

    if difference > 50:
        return {
            "vulnerable": True,
            "confidence": "high",
            "evidence":   "Page length changed by " + str(difference) + " characters between true and false SQL conditions - confirms boolean-based blind SQL injection",
            "vuln_type":  "blind_sqli"
        }
    elif difference > 20:
        return {
            "vulnerable": True,
            "confidence": "medium",
            "evidence":   "Page length changed by " + str(difference) + " characters - possible blind SQL injection detected",
            "vuln_type":  "blind_sqli"
        }
    else:
        return {
            "vulnerable": False,
            "confidence": "low",
            "evidence":   "No significant page length difference detected",
            "vuln_type":  "blind_sqli"
        }

def analyze_response(response: dict, vuln_type: str, form_context: dict) -> dict:
    if response.get("skipped"):
        return {"vulnerable": False, "confidence": "low", "evidence": "", "vuln_type": vuln_type, "payload": response["payload"], "url": response["url"], "input": response["input_name"], "response": ""}
    quick_hit = quick_check(response, vuln_type)

    if quick_hit:
        return {
            "vulnerable":        True,
            "confidence":        "high",
            "evidence":          get_evidence_message(vuln_type, response, quick_hit),
            "next_payload_hint": "",
            "vuln_type":         vuln_type,
            "payload":           response["payload"],
            "url":               response["url"],
            "input":             response["input_name"],
            "response":          response["body"][:150]
        }

    prompt = f"""You are a senior penetration tester analyzing an HTTP response.
Return ONLY a JSON object with these exact fields, nothing else:
- vulnerable: true or false
- confidence: high, medium, or low
- evidence: one clear sentence explaining what you saw as proof
- next_payload_hint: what kind of payload to try next
- vuln_type: confirmed vulnerability type if found

Payload injected: {response['payload']}
Input field: {response['input_name']}
Vuln type tested: {vuln_type}
HTTP status: {response['status_code']}
Response time: {response['response_time']}s
Response body: {response['body'][:800]}"""

    try:
        result_text = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt
        ).text.strip()
        result_text = result_text.replace("```json","").replace("```","").strip()
        result = json.loads(result_text)
        if not result.get("evidence") or result["evidence"] == "":
            result["evidence"] = get_evidence_message(vuln_type, response, quick_hit)
    except Exception:
        result = {
            "vulnerable":        False,
            "confidence":        "low",
            "evidence":          get_evidence_message(vuln_type, response, quick_hit),
            "next_payload_hint": "",
            "vuln_type":         vuln_type
        }

    result["payload"]  = response["payload"]
    result["url"]      = response["url"]
    result["input"]    = response["input_name"]
    result["response"] = response["body"][:150]
    return result
