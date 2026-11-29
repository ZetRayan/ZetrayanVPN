# ZetrayanVPN

Лёгкий Windows VPN-клиент поверх **Xray-core** (TUN-режим через Wintun) с поддержкой **двух слотов (ВПН 1 / ВПН 2)**, каскадного и раздельного подключения, автоматическим извлечением заголовков **Happ** для подписок, встроенной диагностикой узлов, а также **пультом управления WARP на VPS** и серверными скриптами для **3x-ui**.

## Основные возможности

### 1. VPN-клиент (`app/`)
- **Два слота подключения (ВПН 1 и ВПН 2)**:
  - Одиночный режим (любой из слотов).
  - **Каскад (`ВПН 1 → ВПН 2`)**: второй сервер подключается поверх первого через `dialerProxy`.
  - Раздельный режим (два независимых подключения одновременно с выбором приоритета).
- **TUN-режим (`wintun.dll`)**: перехват трафика всей системы, системный трей и автозапуск Windows.
- **Подписки и форматы конфигов**:
  - Поддержка URL подписок (включая base64 и JSON-профили Xray) и ручных ссылок `vless://`, `vmess://`, `trojan://`, `ss://` (в т.ч. `reality`, `xhttp`, `grpc`, `ws`).
  - Поддержка балансируемых/резервных пулов (`proxy-fallback-1`, `proxy-lte-*`).
- **Динамическое извлечение заголовков Happ ([`app/happ_ids.py`](app/happ_ids.py))**:
  - При обновлении подписок автоматически формирует `User-Agent`, `X-HWID`, `X-Device-OS`, `X-Ver-OS`, `X-Device-model`, `X-Device-Locale`, `X-Bundle-ID` из установленного клиента Happ (`Happ.exe`, `Qt6Core.dll`) и реестра Windows (с безопасным fallback на стандартный `MachineGuid`, без сохранения каких-либо ключей в репозитории).
- **Диагностика и редактор**: проверка TCP ping, TLS handshake, HTTP 204 через прокси, внешнего IP и встроенный JSON-редактор конфигурации Xray с валидацией.

### 2. WARP Пульт (`warp_remote/`)
- Отдельный GUI-пульт ([`warp_remote/warp_remote.py`](warp_remote/warp_remote.py)) для удалённого управления WARP-слотами и пулом зарубежных мостов на своём VPS по SSH (`paramiko`):
  - деплой скрипта и конфигурации на VPS с автоматической подстановкой локальных Happ-заголовков ([`app/happ_ids.py`](app/happ_ids.py));
  - кнопки **«Найти новые WARP»** (`auto-reconfigure`), **«Сменить WARP»** (`switch`) и **«Проверить»** (`check-bridges`);
  - индикация фактической страны Cloudflare (`cdn-cgi/trace`) и двойной проверки Google (`generativelanguage` + `policies.google.com/terms`), включая предупреждение при определении IP как `Russia`/`Iran`.

### 3. Серверная часть для VPS (`server/`)
- Контроллер [`server/warp_ctl.py`](server/warp_ctl.py), установщик [`server/setup_vps.sh`](server/setup_vps.sh) и шаблон [`server/xray_template.example.json`](server/xray_template.example.json) для панели **3x-ui** — подробнее см. [`server/README.md`](server/README.md).

## Структура проекта
```text
app/
  main.py            — графический интерфейс ZetrayanVPN (Tkinter) и управление Xray/треем
  config_builder.py  — генерация конфигурации Xray (TUN, каскад, балансировка)
  parser.py          — парсер подписок, VLESS/VMess/Trojan/SS и Xray JSON
  happ_ids.py        — динамическое извлечение User-Agent и X-HWID (Happ)
  diagnostics.py     — проверка TCP/TLS/204/внешнего IP
  sysproxy.py        — управление WinINET-прокси (сброс при старте)
  tray_utils.py      — генерация иконок, трей и автозапуск Windows
  assets/            — icon.ico / icon.png
warp_remote/
  warp_remote.py     — графический пульт управления WARP на VPS (SSH)
  vps_warp_client.py — SSH-клиент и синхронизация скрипта/настроек с VPS
server/
  warp_ctl.py        — серверный контроллер WARP-слотов и мостов для 3x-ui
  setup_vps.sh       — скрипт установки зависимостей и warp-ctl на VPS
  config.example.json
  xray_template.example.json
  README.md          — инструкция по установке и командам на VPS
scripts/
  download_core.ps1  — скрипт загрузки Xray-core и Wintun в папку core/
```

## Быстрый старт (Windows)
1. Установите зависимости:
   ```powershell
   pip install -r requirements.txt
   ```
2. Скачайте ядро Xray и Wintun (`xray-client.exe`, `wintun.dll`, `geoip.dat`, `geosite.dat`) в папку `core/`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\download_core.ps1
   ```
3. Запустите клиент (для TUN-режима потребуются права Администратора):
   ```powershell
   python app\main.py
   ```
   или через [`Запустить ZetrayanVPN.bat`](Запустить%20ZetrayanVPN.bat).
4. Для управления WARP-пулом на сервере запустите [`Запустить WARP Пульт.bat`](Запустить%20WARP%20Пульт.bat) или `python warp_remote\warp_remote.py`.

## Сборка `.exe` (опционально)
```powershell
pip install pyinstaller
pyinstaller --noconfirm --onefile --windowed --name ZetrayanVPN `
  --icon app\assets\icon.ico `
  --add-data "app\assets;app\assets" `
  --hidden-import pystray._win32 `
  --hidden-import PIL._tkinter_finder `
  app\main.py
```
После сборки положите рядом с `ZetrayanVPN.exe` папку `core/` (содержимое, скачанное через `download_core.ps1`).

---
Автор: **ZetRayan**
