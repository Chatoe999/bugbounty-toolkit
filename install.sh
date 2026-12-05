#!/usr/bin/env bash
# install.sh — установка опциональных внешних инструментов для тулкита.
# Все инструменты НЕОБЯЗАТЕЛЬНЫ: скрипты на Python работают и без них.
# set -e

GO_BIN="$HOME/go/bin"
export PATH="$PATH:$GO_BIN:/usr/local/bin"

need_cmd() { command -v "$1" >/dev/null 2>&1; }

echo "== Проверка окружения =="
for c in python3 curl dig git go; do
  if need_cmd "$c"; then echo "  [ok] $c"; else echo "  [нет] $c"; fi
done

echo
echo "== Python-зависимости =="
python3 -c "import requests" 2>/dev/null && echo "  [ok] requests" || echo "  [нет] requests (pip install requests — опционально, тулкит использует только stdlib)"

install_go_tool() {
  local name="$1" pkg="$2"
  if need_cmd "$name"; then
    echo "  [ok] $name уже установлен"
    return
  fi
  if need_cmd go; then
    echo "  -> ставлю $name ..."
    go install -v "$pkg" 2>&1 | tail -1
    echo "     готово (бинарь в $GO_BIN — добавь PATH)"
  else
    echo "  [пропуск] $name: нет Go. Установи Go: https://go.dev/dl/"
  fi
}

echo
echo "== Опциональные инструменты (улучшают результаты) =="
install_go_tool "subfinder"   "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_go_tool "nuclei"      "github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest"
install_go_tool "waybackurls" "github.com/lc/waybackurls@latest"
install_go_tool "ffuf"        "github.com/ffuf/ffuf/v2@latest"

echo
echo "== Готово =="
echo "Что реально улучшит результат первым делом:"
echo "  1) subfinder  — больше субдоменов из десятков источников"
echo "  2) nuclei     — запуск шаблонов уязвимостей: nuclei -l recon_out/live.txt"
echo "Подробности: README.md"
