#!/usr/bin/env python3
"""
pipeline.py — оркестратор: гонит всю цепочку одним запуском.

    recon (субдомены+живые хосты) -> urls (URL+параметры) ->
    misconfig (чувств. файлы, headers) -> takeover -> web_checks

Результаты складываются в одну папку output/<domain>/.

Пример:
    python3 pipeline.py example.com -o output/
    python3 pipeline.py example.com --skip web_checks   # пропустить этап
"""

import argparse
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))

STAGES = ["recon", "urls", "misconfig", "takeover", "web_checks"]


def check_external_tools() -> "tuple[list, list]":
    """Внешние инструменты, которые улучшат результаты, но не обязательны."""
    optional = ["subfinder", "nuclei", "waybackurls", "ffuf"]
    found, missing = [], []
    for t in optional:
        (found if shutil.which(t) else missing).append(t)
    return found, missing


def run_stage(stage: str, domain: str, outdir: str, threads: int, deep: bool) -> bool:
    base = os.path.join(outdir, domain)
    subs_file = os.path.join(base, "recon_out", f"{domain}_subdomains.txt")
    live_file = os.path.join(base, "recon_out", f"{domain}_live.txt")
    uparams = os.path.join(base, "recon_out", f"{domain}_urls_with_params.txt")

    def script(name: str, args: list) -> bool:
        cmd = [sys.executable, os.path.join(HERE, name)] + args
        print(f"\n=== {name} {' '.join(args)} ===")
        t0 = time.time()
        rc = subprocess.call(cmd)
        print(f"--- {name} завершён за {time.time() - t0:.0f}с (rc={rc}) ---")
        return rc == 0

    if stage == "recon":
        return script("recon.py", [domain, "-o", os.path.join(base, "recon_out"),
                                   "-t", str(threads)])
    elif stage == "urls":
        if not os.path.exists(subs_file):
            print("[!] Нет файла субдоменов — urls.py всё равно отработает по домену.")
        return script("urls.py", [domain, "-o", os.path.join(base, "recon_out")])
    elif stage == "misconfig":
        if not os.path.exists(live_file):
            print("[!] Нет *_live.txt — пропускаю misconfig (сначала recon).")
            return False
        return script("misconfig.py", [live_file, "-o", os.path.join(base, "misconfig_out"),
                                       "-t", str(threads)])
    elif stage == "takeover":
        if not os.path.exists(subs_file):
            print("[!] Нет файла субдоменов — пропускаю takeover (сначала recon).")
            return False
        return script("takeover.py", [subs_file, "-o", os.path.join(base, "takeover_out"),
                                      "-t", str(threads)])
    elif stage == "web_checks":
        if not os.path.exists(uparams):
            print("[!] Нет *_urls_with_params.txt — пропускаю web_checks (сначала urls).")
            return False
        cmd = [uparams, "-o", os.path.join(base, "webfinds"), "-t", str(threads)]
        if deep:
            cmd.append("--deep")
        return script("web_checks.py", cmd)
    return False


def main():
    ap = argparse.ArgumentParser(description="Полный pipeline bug bounty разведки")
    ap.add_argument("domain")
    ap.add_argument("-o", "--outdir", default="output")
    ap.add_argument("-t", "--threads", type=int, default=25)
    ap.add_argument("--skip", nargs="*", choices=STAGES, default=[],
                    help="этапы, которые пропустить")
    ap.add_argument("--deep", action="store_true", help="включить LFI-пробы в web_checks")
    args = ap.parse_args()

    domain = args.domain.lower().strip().rstrip("/")
    os.makedirs(os.path.join(args.outdir, domain), exist_ok=True)

    found, missing = check_external_tools()
    print(f"[*] Внешние инструменты: найдены={found or '-'}")
    if missing:
        print(f"[i] Не найдены: {', '.join(missing)} — скрипты работают и без них.")
        print("    Установка: ./install.sh  (или см. README)")

    ok_stages = [s for s in STAGES if s not in args.skip]
    print(f"\n[*] План: {' -> '.join(ok_stages)}\n")

    for stage in ok_stages:
        if not run_stage(stage, domain, args.outdir, args.threads, args.deep):
            print(f"[!] Этап '{stage}' упал или пропущен — продолжаю следующий.")

    print(f"\n[+] Готово. Все результаты: {os.path.join(args.outdir, domain)}/")
    print("[i] Дальше — ручная проверка находок из *_findings.txt и составление репортов.")


if __name__ == "__main__":
    main()
