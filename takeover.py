#!/usr/bin/env python3
"""
takeover.py — проверка субдоменного takeover (DNS CNAME указывает на чужой сервис).

Как работает:
  1. Для каждого субдомена резолвит CNAME (dig/nslookup через subprocess).
  2. Сверяет CNAME и тело HTTP-ответа со списком сигнатур известных сервисов
     (S3, Heroku, GitHub Pages, Azure, Shopify, Fastly, Pantheon, ...).
  3. Совпадение сигнатуры = ВЕРОЯТНЫЙ takeover. Финальное подтверждение —
     всегда вручную (зарегистрируй/заяви хост у сервиса и убедись, что контент твой).

Пример:
    python3 takeover.py recon_out/example.com_subdomains.txt -o output/
"""

import argparse
import concurrent.futures as cf
import os
import re
import ssl
import subprocess
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
UA = "Mozilla/5.0 (compatible; bugbounty-takeover/1.0)"

# (имя сервиса, регулярка для CNAME, регулярка для тела ответа)
SIGNATURES = [
    ("AWS S3",        r"\.s3[.-]amazonaws\.com|s3-[a-z0-9-]+\.amazonaws\.com", r"The specified bucket does not exist|NoSuchBucket"),
    ("Heroku",        r"\.herokuapp\.com",                                     r"No such app|herokucdn\.com/error-pages"),
    ("GitHub Pages",  r"\.github\.io",                                         r"There isn't a GitHub Pages site here|404.*not found"),
    ("Azure Cloud",   r"\.azurewebsites\.net|\.cloudapp\.azure\.com",          r"404 Web Site not found"),
    ("Azure CDN",     r"\.azureedge\.net|\.azurefd\.net",                      r"The requested content does not exist"),
    ("Shopify",       r"\.myshopify\.com",                                     r"Sorry, this shop is currently unavailable"),
    ("Fastly",        r"\.fastly\.net|\.fastly\.net.*edgekey",                 r"Fastly error: unknown domain"),
    ("Cloudflare",    r"\.cloudflare\.net",                                    r"Error 1000.*DNS points to prohibited IP"),
    ("Pantheon",      r"\.pantheonsite\.io",                                   r"The gods are wise, but do not know of the site which you seek"),
    ("Surge.sh",      r"\.surge\.sh",                                          r"project not found"),
    ("Zendesk",       r"\.zendesk\.com",                                       r"Help Center Closed|this help center no longer exists"),
    ("Tumblr",        r"\.tumblr\.com",                                        r"Whatever you were looking for doesn't currently exist"),
    ("Bitbucket",     r"\.bitbucket\.io",                                      r"Repository not found"),
    ("Intercom",      r"\.customintercom\.com|\.intercom\.io",                 r"This page is reserved for artistic pigs"),
    ("Webflow",       r"\.proxy-ssl\.webflow\.com",                            r"The page you are looking for doesn't exist or has been moved"),
    ("Readme.io",     r"\.readme\.io",                                         r"Project doesnt exist... yet!"),
    ("Teamwork",      r"\.teamwork\.com",                                      r"Oops - We didn't find your site."),
    ("Helpjuice",     r"\.helpjuice\.com",                                     r"We could not find what you're looking for"),
    ("Tilda",         r"\.tilda\.ws",                                          r"Please renew your subscription"),
    ("Netlify",       r"\.netlify\.global|\.netlify\.com",                     r"Not Found - Request ID"),
    ("Vercel",        r"\.vercel\.app",                                        r"DEPLOYMENT_NOT_FOUND|The deployment could not be found"),
]


def subprocess_os_ok(binname: str) -> bool:
    import shutil
    return shutil.which(binname) is not None


def get_cname(host: str) -> "str | None":
    """Получает CNAME через dig или nslookup (что найдётся в системе)."""
    if subprocess_os_ok("dig"):
        try:
            p = subprocess.run(["dig", "+short", "CNAME", host],
                               capture_output=True, text=True, timeout=10)
            for line in p.stdout.split():
                if "." in line and not line.isdigit():
                    return line.rstrip(".")
        except Exception:
            pass
    elif subprocess_os_ok("nslookup"):
        try:
            p = subprocess.run(["nslookup", "-type=cname", host],
                               capture_output=True, text=True, timeout=10)
            m = re.search(r"canonical name\s*=\s*(\S+)", p.stdout, re.I)
            if m:
                return m.group(1).rstrip(".")
        except Exception:
            pass
    return None


def http_body(url: str, timeout: int = 10) -> "str | None":
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.read(100_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.read(50_000).decode("utf-8", "replace")
    except Exception:
        return None


def check_host(host: str, timeout: int = 10) -> "dict | None":
    host = host.strip()
    if not host:
        return None
    cname = get_cname(host)
    body = http_body(f"https://{host}", timeout) or http_body(f"http://{host}", timeout) or ""

    for service, cname_re, body_re in SIGNATURES:
        matched_cname = cname and re.search(cname_re, cname, re.I)
        matched_body = body and re.search(body_re, body, re.I)
        if matched_cname and matched_body:
            return {"host": host, "service": service, "cname": cname,
                    "status": "HIGH", "note": "CNAME + тело ответа совпадают с сигнатурой"}
        if matched_body:
            return {"host": host, "service": service, "cname": cname or "-",
                    "status": "MEDIUM", "note": "тело ответа совпадает, CNAME не найден — проверить вручную"}
    return None


def main():
    ap = argparse.ArgumentParser(description="Проверка субдоменного takeover")
    ap.add_argument("hosts_file", help="файл со списком субдоменов (recon.py выдаёт *_subdomains.txt)")
    ap.add_argument("-o", "--outdir", default="takeover_out")
    ap.add_argument("-t", "--threads", type=int, default=25)
    ap.add_argument("--timeout", type=int, default=10)
    args = ap.parse_args()

    with open(args.hosts_file) as f:
        hosts = [l.strip() for l in f if l.strip()]
    print(f"[*] Проверяю {len(hosts)} хостов на takeover (сигнатур: {len(SIGNATURES)}) ...")

    results = []
    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        for r in ex.map(lambda h: check_host(h, args.timeout), hosts):
            if r:
                results.append(r)
                print(f"    [{r['status']}] {r['host']} -> {r['service']} ({r['note'][:60]})")

    os.makedirs(args.outdir, exist_ok=True)
    out = os.path.join(args.outdir, "takeover_findings.txt")
    with open(out, "w") as f:
        for r in results:
            f.write(f"[{r['status']}] {r['host']}  service={r['service']}  cname={r['cname']}\n"
                    f"    {r['note']}\n\n")
    print(f"[+] Кандидатов: {len(results)} -> {out}")
    print("[i] Takeover подтверждается ТОЛЬКО вручную: проверь регистрацию домена у сервиса.")


if __name__ == "__main__":
    main()
