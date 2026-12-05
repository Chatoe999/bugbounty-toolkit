#!/usr/bin/env python3
"""
urls.py — сбор URL-ов и параметров домена из публичных архивов (Wayback CDX, OTX).
Аналог waybackurls/gau на чистом Python: работает без установки внешних инструментов.

Результат:
  <domain>_urls.txt          — все найденные URL
  <domain>_params.txt        — уникальные параметры (для XSS/SQLi/SSRF проверки)
  <domain>_urls_with_params.txt — только URL с параметрами

Пример:
    python3 urls.py example.com -o recon_out/
"""

import argparse
import concurrent.futures as cf
import json
import os
import re
import ssl
import urllib.parse
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
UA = {"User-Agent": "Mozilla/5.0 (compatible; bugbounty-urls/1.0)"}

# Расширения статики, которые обычно не интересны для тестирования
SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff",
            ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webm", ".pdf", ".zip",
            ".webp", ".avif")


def fetch(url: str, timeout: int = 40) -> str:
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.read(2_000_000).decode("utf-8", "replace")
    except Exception:
        return ""


def from_wayback_cdx(domain: str, timeout: int) -> set:
    """Wayback Machine CDX API — большой исторический слепок URL."""
    print("[*] Запрос к Wayback CDX API (может занять минуту) ...")
    url = (f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
           f"&output=json&collapse=urlkey&fl=original&limit=50000")
    body = fetch(url, timeout=timeout)
    urls = set()
    if body:
        try:
            rows = json.loads(body)
            for row in rows[1:]:
                if row:
                    urls.add(row[0])
        except (json.JSONDecodeError, ValueError):
            pass
    print(f"    wayback: {len(urls)}")
    return urls


def from_otx(domain: str, timeout: int) -> set:
    """AlienVault OTX — пейджированный список URL."""
    urls = set()
    base = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list"
    for page in range(1, 41):  # до 40 страниц * 100 = 4000 URL
        body = fetch(f"{base}?limit=100&page={page}", timeout=timeout)
        if not body:
            break
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            break
        got = data.get("url_list", [])
        for item in got:
            u = item.get("url", "")
            if u:
                urls.add(u)
        if len(got) < 100:
            break
    print(f"    OTX: {len(urls)}")
    return urls


def normalize(domain: str, urls: set) -> set:
    """Отбрасываем статику, чужие домены, мусор."""
    keep = set()
    for u in urls:
        try:
            p = urllib.parse.urlparse(u)
        except ValueError:
            continue
        if not p.scheme or p.netloc == "":
            continue
        host = p.netloc.split("@")[-1].split(":")[0].lower()
        if not (host == domain or host.endswith("." + domain)):
            continue
        path = p.path.lower()
        if path.endswith(SKIP_EXT):
            continue
        keep.add(u)
    return keep


def extract_params(urls: set) -> "tuple[set, set]":
    """(URL с параметрами, набор уникальных имён параметров)."""
    with_params, names = set(), set()
    for u in urls:
        q = urllib.parse.urlsplit(u).query
        if q:
            with_params.add(u)
            for k in urllib.parse.parse_qs(q, keep_blank_values=True):
                names.add(k)
    return with_params, names


def main():
    ap = argparse.ArgumentParser(description="Сбор URL из архивов (wayback/OTX)")
    ap.add_argument("domain")
    ap.add_argument("-o", "--outdir", default="recon_out")
    ap.add_argument("--timeout", type=int, default=40)
    args = ap.parse_args()

    d = args.domain.lower().strip().rstrip("/")
    os.makedirs(args.outdir, exist_ok=True)

    all_urls: set = set()
    all_urls |= from_wayback_cdx(d, args.timeout)
    all_urls |= from_otx(d, args.timeout)

    # если в папке есть список субдоменов от recon.py — заберём и их архивы
    subs_file = os.path.join(args.outdir, f"{d}_subdomains.txt")
    if os.path.exists(subs_file):
        with open(subs_file) as f:
            subs = [l.strip() for l in f if l.strip()][:20]  # топ-20, чтобы не застрять
        with cf.ThreadPoolExecutor(max_workers=8) as ex:
            for res in ex.map(lambda s: from_otx(s, args.timeout), subs):
                all_urls |= res

    urls = normalize(d, all_urls)
    with_params, names = extract_params(urls)

    base = os.path.join(args.outdir, d)
    with open(f"{base}_urls.txt", "w") as f:
        f.write("\n".join(sorted(urls)))
    with open(f"{base}_urls_with_params.txt", "w") as f:
        f.write("\n".join(sorted(with_params)))
    with open(f"{base}_params.txt", "w") as f:
        f.write("\n".join(sorted(names)))

    print(f"[+] Уникальных URL: {len(urls)} -> {base}_urls.txt")
    print(f"[+] URL с параметрами: {len(with_params)} -> {base}_urls_with_params.txt")
    print(f"[+] Уникальных параметров: {len(names)} -> {base}_params.txt")
    print("[i] Дальше: прогони web_checks.py по *_urls_with_params.txt")


if __name__ == "__main__":
    main()
