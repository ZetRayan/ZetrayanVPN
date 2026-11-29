#!/usr/bin/env bash
set -euo pipefail

# Установка / обновление серверной части управления WARP и мостами для 3x-ui (Ubuntu / Debian)
if [[ $EUID -ne 0 ]]; then
  echo "Запустите скрипт от root: sudo bash setup_vps.sh"
  exit 1
fi

apt-get update -y
apt-get install -y python3 python3-cryptography curl sqlite3

mkdir -p /opt/vps-warp
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cp "${SCRIPT_DIR}/warp_ctl.py" /opt/vps-warp/warp_ctl.py
chmod +x /opt/vps-warp/warp_ctl.py
ln -sf /opt/vps-warp/warp_ctl.py /usr/local/bin/warp-ctl

if [[ ! -f /opt/vps-warp/config.json ]]; then
  cp "${SCRIPT_DIR}/config.example.json" /opt/vps-warp/config.json
  echo "Создан /opt/vps-warp/config.json — укажите subscription_url (или задеплойте из WARP Пульта)."
fi

if [[ ! -f /etc/x-ui/x-ui.db ]]; then
  echo "Внимание: /etc/x-ui/x-ui.db не найден. Сначала установите панель 3x-ui."
else
  echo "3x-ui найден. Проверка состояния warp-ctl..."
  /usr/local/bin/warp-ctl status || true
fi

echo "Готово! Утилита доступна как: warp-ctl status | auto-reconfigure | check-bridges | switch next"
