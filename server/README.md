# Серверная часть (VPS + 3x-ui + WARP-мосты)

Набор скриптов и шаблонов для VPS (Ubuntu / Debian) с установленной панелью **3x-ui**, позволяющий маршрутизировать трафик через Cloudflare WARP (`wireguard`, `noKernelTun: true`, `ForceIPv4`) поверх пула зарубежных мостов (`dialerProxy`) и управлять ими удалённо по SSH из [`warp_remote/warp_remote.py`](../warp_remote/warp_remote.py).

## Состав папки `server/`

- [`warp_ctl.py`](warp_ctl.py) — CLI-контроллер (`/opt/vps-warp/warp_ctl.py`, симлинк `/usr/local/bin/warp-ctl`):
  - автоматически парсит подписку (VLESS / Base64 / Xray JSON), фильтрует RU/BY/CN/HK/IR;
  - тестирует пары **мост → WARP** в изолированном временном процессе Xray по двум гейтам Google (`generativelanguage.googleapis.com` и `policies.google.com/terms`);
  - регистрирует 4 независимых WARP-слота, подбирает до 4 чистых мостов без `Russia`/`Iran` и обновляет `xrayTemplateConfig` в `/etc/x-ui/x-ui.db` с перезапуском `x-ui`.
- [`setup_vps.sh`](setup_vps.sh) — установка зависимостей (`python3`, `python3-cryptography`, `curl`, `sqlite3`) и деплой `warp-ctl`.
- [`config.example.json`](config.example.json) — пример конфигурации `/opt/vps-warp/config.json`.
- [`xray_template.example.json`](xray_template.example.json) — базовый шаблон `xrayTemplateConfig` для **3x-ui** (`warp-out` → `bridge-0` + `UseIPv4` DNS).

## Быстрая установка на VPS

1. Установите **3x-ui** на чистый Ubuntu/Debian VPS.
2. Скопируйте содержимое папки `server/` на сервер и выполните от `root`:
   ```bash
   sudo bash setup_vps.sh
   ```
3. Откройте `/opt/vps-warp/config.json` (или задеплойте автоматически с ПК через GUI [`warp_remote/warp_remote.py`](../warp_remote/warp_remote.py)):
   - `subscription_url` — URL подписки с зарубежными мостами;
   - `happ_headers` — при необходимости заголовки Happ (подтягиваются автоматически с ПК через [`app/happ_ids.py`](../app/happ_ids.py));
   - `exclude_hosts` — домен/IP вашего самого VPS, чтобы не строить петлю сам на себя.
4. Запустите первичную настройку и проверку:
   ```bash
   warp-ctl auto-reconfigure
   warp-ctl status
   ```

## Основные команды `warp-ctl`

- `warp-ctl status` — текущее состояние активного WARP-слота и мостов (JSON).
- `warp-ctl auto-reconfigure` — поиск новых чистых зарубежных мостов и привязка 4 WARP-слотов.
- `warp-ctl check-bridges` — проверка текущих мостов.
- `warp-ctl switch next` / `warp-ctl switch 2` — переключение активного WARP-слота.
- `warp-ctl probe-warps` — перепроверка всех WARP-ключей.

---
Автор: **ZetRayan**
