# paramhunter.py - Hidden Parameter & Endpoint Discovery Tool (Snipe Edition 🔥)

import requests
import re
import argparse
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import os

PARAM_PATTERN = re.compile(r'[?&](\w+)=')
TOKEN_PATTERN = re.compile(r'(token|auth|key|session|debug)[\'"]?\s*[:=]\s*[\'"]([^\'"]+)', re.I)
JS_LINK_PATTERN = re.compile(r'<script[^>]+src=["\'](.*?\.js)["\']', re.I)



def fetch_js_links(html, base_url):
    matches = JS_LINK_PATTERN.findall(html)
    return [urljoin(base_url, src) for src in matches]


def extract_js_content(js_url):
    try:
        res = requests.get(js_url, timeout=5)
        if res.status_code == 200:
            return res.text
    except:
        pass
    return ""


def analyze_js(js_code):
    findings = TOKEN_PATTERN.findall(js_code)
    return findings


def find_params_in_urls(content):
    return list(set(PARAM_PATTERN.findall(content)))


def save_results(domain, params, tokens):
    os.makedirs("output", exist_ok=True)
    with open(f"output/{domain}_params.txt", "w") as f:
        for p in params:
            f.write(p + "\n")
    with open(f"output/{domain}_tokens.txt", "w") as f:
        for key, val in tokens:
            f.write(f"{key} = {val}\n")
    print(f"[✔] Results saved in output/{domain}_*.txt")


def main():
    parser = argparse.ArgumentParser(description="ParamHunter - Advanced Recon Tool")
    parser.add_argument("--url", required=True, help="Target URL to analyze")
    parser.add_argument("--save", action="store_true", help="Save output to files")
    args = parser.parse_args()

    url = args.url
    domain = url.split("//")[-1].split("/")[0]
    print(f"[+] Scanning {url} ...")

    try:
        res = requests.get(url, timeout=10)
        res.raise_for_status()
    except Exception as e:
        print(f"[!] Failed to fetch URL: {e}")
        return

    html = res.text
    js_links = fetch_js_links(html, url)

    print(f"[+] Found {len(js_links)} JS files")
    for js in js_links:
        print(f"    - {js}")

    found_tokens = []
    for js_url in js_links:
        js_code = extract_js_content(js_url)
        findings = analyze_js(js_code)
        if findings:
            found_tokens.extend(findings)

    url_params = find_params_in_urls(html + "\n".join(js_links))

    print("\n[+] Parameters Discovered:")
    for p in url_params:
        print(f"    - {p}")

    print("\n[+] Sensitive Keys/Tokens Found in JS:")
    for key, val in found_tokens:
        print(f"    - {key} = {val}")

    if args.save:
        save_results(domain, url_params, found_tokens)

if __name__ == '__main__':
    main()
