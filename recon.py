#!/usr/bin/env python3
"""
recon.py — базовая разведка домена для bug bounty.

Что делает:
  1. Собирает субдомены из публичных источников (crt.sh, HackerTarget, AlienVault OTX),
     опционально использует subfinder, если он установлен.
  2. Проверяет живые HTTP/HTTPS хосты (probe), собирает статус-коды, тайтлы, сервер.

Только для доменов, на которых у тебя ЕСТЬ РАЗРЕШЕНИЕ (scope программы bug bounty).

Примеры:
    python3 recon.py example.com
    python3 recon.py example.com -o output/ -t 40 --no-probe
"""

import argparse
import concurrent.futures as cf
import json
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request

USER_AGENT = "Mozilla/5.0 (compatible; bugbounty-recon/1.0)"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

# ---------- HTTP helper ----------

def http_get(url: str, timeout: int = 10) -> "tuple[int, dict, str] | None":
    """GET-запрос через urllib, возвращает (status, headers, body) или None."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            body = r.read(200_000).decode("utf-8", "replace")
            return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), (e.read(50_000).decode("utf-8", "replace"))
    except Exception:
        return None


def title_of(html: str) -> str:
    low = html.lower()
    start, end = low.find("<title"), low.find("</title>")
    if start == -1 or end == -1:
        return ""
    gt = low.find(">", start)
    if gt == -1 or gt >= end:
        return ""
    return " ".join(html[gt + 1:end].split())[:120]

# ---------- Источники субдоменов ----------

def from_crtsh(domain: str, timeout: int = 30) -> set:
    """Certificate Transparency: crt.sh (может быть медленным, есть повторные попытки)."""
    out = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    for attempt in range(3):
        res = http_get(url, timeout=timeout)
        if res and res[0] == 200:
            try:
                data = json.loads(res[2])
                for row in data:
                    name = row.get("name_value", "")
                    for n in name.split("\n"):
                        n = n.strip().lower().lstrip("*.")
                        if n.endswith(domain) and "*" not in n:
                            out.add(n)
                return out
            except (json.JSONDecodeError, ValueError):
                return out
        time.sleep(2)
    return out


def from_hackertarget(domain: str, timeout: int = 20) -> set:
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    res = http_get(url, timeout=timeout)
    out = set()
    if res and res[0] == 200 and "error check your search" not in res[2].lower():
        for line in res[2].splitlines():
            host = line.split(",")[0].strip().lower()
            if host.endswith(domain):
                out.add(host)
    return out


def from_otx(domain: str, timeout: int = 30) -> set:
    out = set()
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/subdomains"
    res = http_get(url, timeout=timeout)
    if res and res[0] == 200:
        try:
            data = json.loads(res[2])
            for s in data.get("subdomains", []):
                s = s.strip().lower()
                if s.endswith(domain):
                    out.add(s)
        except (json.JSONDecodeError, ValueError):
            pass
    return out


def from_subfinder(domain: str) -> set:
    """Использует subfinder, если он установлен (быстрее и больше источников)."""
    binpath = shutil.which("subfinder")
    if not binpath:
        return set()
    try:
        p = subprocess.run([binpath, "-d", domain, "-silent", "-all"],
                           capture_output=True, text=True, timeout=300)
        return {l.strip().lower() for l in p.stdout.splitlines()
                if l.strip().endswith(domain)}
    except Exception:
        return set()


def enumerate_subdomains(domain: str, use_tools: bool = True) -> set:
    print(f"[*] Сбор субдоменов для {domain} ...")
    subs: set = {domain}
    sources = {}

    if use_tools and shutil.which("subfinder"):
        sources["subfinder"] = from_subfinder(domain)
    sources["crt.sh"] = from_crtsh(domain)
    sources["HackerTarget"] = from_hackertarget(domain)
    sources["OTX"] = from_otx(domain)

    for name, found in sources.items():
        print(f"    {name}: {len(found)}")
        subs |= found

    # фильтрация мусора
    subs = {s for s in subs if s and "." in s and len(s) <= 253}
    print(f"[+] Всего уникальных субдоменов: {len(subs)}")
    return subs

# ---------- Probe живых хостов ----------

def probe_host(sub: str, timeout: int = 8) -> "dict | None":
    base = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{sub}"
        res = http_get(url, timeout=timeout)
        if res:
            status, headers, body = res
            base = {
                "host": sub,
                "url": url if status < 400 else urllib.parse.urljoin(url, headers.get("Location", "")) or url,
                "scheme": scheme,
                "status": status,
                "title": title_of(body),
                "server": headers.get("Server", ""),
                "redirect": headers.get("Location", ""),
            }
            return base
    return None


def probe_all(subs: set, threads: int = 30, timeout: int = 8) -> list:
    print(f"[*] Probe {len(subs)} хостов, {threads} потоков ...")
    live = []
    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        futs = {ex.submit(probe_host, s, timeout): s for s in sorted(subs)}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            r = fut.result()
            if r:
                live.append(r)
            if i % 50 == 0:
                print(f"    ... {i}/{len(subs)}, живых: {len(live)}")
    print(f"[+] Живых хостов: {len(live)}")
    return live

# ---------- main ----------

def main():
    ap = argparse.ArgumentParser(description="Recon: субдомены + живые хосты")
    ap.add_argument("domain", help="корневой домен, напр. example.com")
    ap.add_argument("-o", "--outdir", default="recon_out", help="папка для результатов")
    ap.add_argument("-t", "--threads", type=int, default=30)
    ap.add_argument("--no-probe", action="store_true", help="только список субдоменов")
    ap.add_argument("--no-tools", action="store_true", help="не использовать subfinder")
    args = ap.parse_args()

    d = args.domain.lower().strip().replace("https://", "").replace("http://", "").rstrip("/")
    import os
    os.makedirs(args.outdir, exist_ok=True)

    subs = enumerate_subdomains(d, use_tools=not args.no_tools)
    subs_file = os.path.join(args.outdir, f"{d}_subdomains.txt")
    with open(subs_file, "w") as f:
        f.write("\n".join(sorted(subs)))
    print(f"[+] Список субдоменов: {subs_file}")

    if not args.no_probe:
        live = probe_all(subs, threads=args.threads)
        live_file = os.path.join(args.outdir, f"{d}_live.txt")
        with open(live_file, "w") as f:
            for r in live:
                f.write(f"{r['url']} [{r['status']}] {r['server']} | {r['title']}\n")
        print(f"[+] Живые хосты: {live_file}")

    if not shutil.which("subfinder") and not args.no_tools:
        print("[i] Совет: установи subfinder (go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest) — результатов будет больше.")


if __name__ == "__main__":
    main()
