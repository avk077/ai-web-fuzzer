import requests
import time

# Maps each Juice Shop page to: (api_path, method, relevant_fields)
# Only test payloads on fields that actually reach the backend
JUICESHOP_API_MAP = {
    "/#/login": {
        "path":   "/rest/user/login",
        "method": "POST",
        "fields": ["email", "password"],
    },
    "/#/register": {
        "path":   "/api/Users/",
        "method": "POST",
        "fields": ["emailControl", "passwordControl", "repeatPasswordControl", "securityAnswerControl"],
    },
    # /#/forgot-password skipped — endpoint validates security answer before SQL,
    # so injection payloads always get 401 and never reach the database
    "/#/contact": {
        "path":   "/api/Feedbacks/",
        "method": "POST",
        "fields": ["comment", "rating"],
    },
    "/#/complain": {
        "path":   "/api/Complaints/",
        "method": "POST",
        "fields": ["message"],
    },
    "/#/search": {
        "path":   "/rest/products/search",
        "method": "GET",
        "fields": ["q", "mat-input-0", "mat-input-1"],
    },
    "/#/recycling": {
        "path":   "/api/Recycles/",
        "method": "POST",
        "fields": ["quantity", "address"],
    },
}

def inject_payload(form: dict, target_input: str,
                   payload: str, session: requests.Session) -> dict:

    page_url = form.get("page_url", form.get("url", ""))
    base_url = page_url.split("/#/")[0] if "/#/" in page_url else ""

    # Look up Juice Shop API mapping
    api_info = None
    for fragment, info in JUICESHOP_API_MAP.items():
        if fragment in page_url:
            api_info = info
            break

    if api_info:
        # Skip inputs that don't belong to this endpoint — avoids false positives
        if target_input not in api_info["fields"]:
            return {
                "status_code":   0,
                "response_time": 0,
                "body":          "SKIPPED",
                "headers":       {},
                "payload":       payload,
                "input_name":    target_input,
                "url":           base_url + api_info["path"],
                "skipped":       True
            }

        api_url = base_url + api_info["path"]
        start   = time.time()
        try:
            if api_info["method"] == "POST":
                resp = session.post(api_url, json={target_input: payload}, timeout=3)
            else:
                resp = session.get(api_url, params={target_input: payload}, timeout=3)
            elapsed = time.time() - start
            return {
                "status_code":   resp.status_code,
                "response_time": round(elapsed, 2),
                "body":          resp.text,
                "headers":       dict(resp.headers),
                "payload":       payload,
                "input_name":    target_input,
                "url":           page_url
            }
        except requests.exceptions.Timeout:
            elapsed = time.time() - start
            return {
                "status_code":   0,
                "response_time": round(elapsed, 2),
                "body":          "TIMEOUT",
                "headers":       {},
                "payload":       payload,
                "input_name":    target_input,
                "url":           page_url,
                "timed_out":     True
            }

    # Non-Juice Shop fallback
    form_url = form["url"]
    if form_url.endswith("#") or form_url == "#":
        form_url = page_url.split("#")[0]

    data = {}
    for inp in form["inputs"]:
        if inp["name"] == target_input:
            data[inp["name"]] = payload
        elif inp["type"] == "password":
            data[inp["name"]] = "password123"
        elif inp["type"] == "hidden":
            data[inp["name"]] = inp["value"]
        elif inp["type"] == "submit":
            data[inp["name"]] = inp["value"] or "Submit"
        else:
            data[inp["name"]] = inp["value"] or "test"

    start = time.time()
    try:
        if form["method"] == "POST":
            resp = session.post(form_url, data=data, timeout=3)
        else:
            resp = session.get(form_url, params=data, timeout=3)
        elapsed = time.time() - start
        return {
            "status_code":   resp.status_code,
            "response_time": round(elapsed, 2),
            "body":          resp.text,
            "headers":       dict(resp.headers),
            "payload":       payload,
            "input_name":    target_input,
            "url":           form_url
        }
    except requests.exceptions.Timeout:
        elapsed = time.time() - start
        return {
            "status_code":   0,
            "response_time": round(elapsed, 2),
            "body":          "TIMEOUT",
            "headers":       {},
            "payload":       payload,
            "input_name":    target_input,
            "url":           form_url,
            "timed_out":     True
        }
