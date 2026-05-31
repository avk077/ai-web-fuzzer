from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
import time
from urllib.parse import urljoin, urlparse

def get_driver():
    options = Options()
    options.add_argument("--headless")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")
    options.add_argument("--window-size=1920,1080")
    options.binary_location = "/usr/bin/chromium"
    service = Service("/usr/bin/chromedriver")
    driver = webdriver.Chrome(service=service, options=options)
    return driver

def get_inputs(driver):
    inputs = []
    try:
        all_inputs = driver.find_elements(By.TAG_NAME, "input")
        for inp in all_inputs:
            name  = inp.get_attribute("name") or inp.get_attribute("id") or inp.get_attribute("placeholder")
            itype = inp.get_attribute("type") or "text"
            if name and itype not in ("hidden", "submit", "button", "checkbox", "radio"):
                already = any(i["name"] == name for i in inputs)
                if not already:
                    inputs.append({
                        "name":  name,
                        "type":  itype,
                        "value": ""
                    })
        all_textareas = driver.find_elements(By.TAG_NAME, "textarea")
        for inp in all_textareas:
            name = inp.get_attribute("name") or inp.get_attribute("id")
            if name:
                inputs.append({
                    "name":  name,
                    "type":  "textarea",
                    "value": ""
                })
    except Exception:
        pass
    return inputs

def get_js_links(driver, base_url):
    links = []
    try:
        base_domain = urlparse(base_url).netloc
        all_links = driver.find_elements(By.TAG_NAME, "a")
        for a in all_links:
            href = a.get_attribute("href") or ""
            if href and urlparse(href).netloc == base_domain:
                links.append(href)
    except Exception:
        pass
    return links

def crawl_js(base_url: str, max_pages: int = 20) -> list:
    driver  = get_driver()
    targets = []
    visited = set()
    seen_forms = set()

    # Check if Juice Shop
    is_juiceshop = "3000" in base_url or "juice" in base_url.lower()

    if is_juiceshop:
        pages = [
            base_url + "/#/login",
            base_url + "/#/register",
            base_url + "/#/forgot-password",
            base_url + "/#/contact",
            base_url + "/#/complain",
            base_url + "/#/search",
            base_url + "/#/recycling",
        ]
    else:
        # For any other JS site — start from base and discover
        pages = [
            base_url,
            base_url.rstrip("/") + "/login",
            base_url.rstrip("/") + "/signin",
            base_url.rstrip("/") + "/register",
            base_url.rstrip("/") + "/signup",
            base_url.rstrip("/") + "/contact",
            base_url.rstrip("/") + "/search",
            base_url.rstrip("/") + "/forgot-password",
        ]

    try:
        queue = list(pages)

        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)

            try:
                driver.get(url)
                time.sleep(3)

                inputs = get_inputs(driver)

                if inputs:
                    form_key = url + str(sorted([i["name"] for i in inputs]))
                    if form_key not in seen_forms:
                        seen_forms.add(form_key)
                        targets.append({
                            "url":         url,
                            "method":      "POST",
                            "inputs":      inputs,
                            "page_source": driver.page_source[:2000]
                        })
                        print("\r  Found form on: " + url + "          ")

                # Discover more links for non-juiceshop sites
                if not is_juiceshop:
                    new_links = get_js_links(driver, base_url)
                    for link in new_links:
                        if link not in visited:
                            queue.append(link)

            except Exception:
                continue

    finally:
        driver.quit()

    return targets
