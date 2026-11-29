"""
warp_remote/vps_warp_client.py
SSH-клиент и менеджер настроек для управления пулом зарубежных мостов и WARP на VPS.
"""

from __future__ import annotations

import json
import os
import paramiko

from app.happ_ids import get_happ_headers


DEFAULT_VPS_SETTINGS = {
    "host": "",
    "port": 22,
    "user": "root",
    "password": "",
    "subscription_url": "",
}


def sanitize_subscription_url(url: str | None) -> str:
    u = str(url or "").strip()
    if not u or not u.startswith(("http://", "https://")) or any(ord(ch) > 127 for ch in u):
        return ""
    return u


def load_vps_settings(path: str) -> dict:
    res = dict(DEFAULT_VPS_SETTINGS)
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                res.update(data)
        except Exception:
            pass
    res["subscription_url"] = sanitize_subscription_url(res.get("subscription_url"))
    return res


def save_vps_settings(path: str, cfg: dict):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    clean = dict(cfg)
    clean["subscription_url"] = sanitize_subscription_url(clean.get("subscription_url"))
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(clean, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _connect_ssh(cfg: dict, timeout: float = 10.0) -> paramiko.SSHClient:
    host = (cfg.get("host") or "").strip()
    user = (cfg.get("user") or "root").strip()
    pwd = cfg.get("password") or ""
    port = int(cfg.get("port") or 22)
    if not host or not pwd:
        raise ValueError("Укажите IP адрес и пароль VPS")

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(host, port=port, username=user, password=pwd, timeout=timeout, banner_timeout=timeout)
    return ssh


def run_warp_ctl(cfg: dict, args: list[str], timeout: float = 60.0) -> dict:
    """Выполняет /usr/local/bin/warp-ctl на VPS и парсит JSON-ответ."""
    ssh = _connect_ssh(cfg, timeout=10.0)
    try:
        cmd = "/usr/local/bin/warp-ctl " + " ".join(str(a) for a in args)
        _stdin, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        if not out:
            return {"ok": False, "error": err or "Пустой ответ от warp-ctl на VPS"}
        last_line = [ln.strip() for ln in out.splitlines() if ln.strip()][-1]
        return json.loads(last_line)
    finally:
        ssh.close()


def deploy_warp_ctl(cfg: dict, local_script_path: str) -> dict:
    """Заливает server/warp_ctl.py и config.json (с динамическими Happ-заголовками и подпиской) на VPS."""
    if not os.path.exists(local_script_path):
        return {"ok": False, "error": f"Не найден {local_script_path}"}

    with open(local_script_path, "r", encoding="utf-8") as f:
        script_src = f.read()

    host = (cfg.get("host") or "").strip()
    sub_url = sanitize_subscription_url(cfg.get("subscription_url"))
    happ_headers = get_happ_headers()
    vps_cfg = {
        "subscription_url": sub_url,
        "happ_headers": happ_headers,
        "target_bridge_count": 4,
        "initial_warp_slots": 4,
        "exclude_hosts": [host] if host else [],
    }

    ssh = _connect_ssh(cfg, timeout=10.0)
    try:
        ssh.exec_command("mkdir -p /opt/vps-warp")[1].read()
        sftp = ssh.open_sftp()
        with sftp.file("/opt/vps-warp/warp_ctl.py", "w") as rf:
            rf.write(script_src)
        with sftp.file("/opt/vps-warp/config.json", "w") as rf:
            rf.write(json.dumps(vps_cfg, ensure_ascii=False, indent=2))
        sftp.close()
        _, out, err = ssh.exec_command(
            "chmod +x /opt/vps-warp/warp_ctl.py && ln -sf /opt/vps-warp/warp_ctl.py /usr/local/bin/warp-ctl && /usr/local/bin/warp-ctl status",
            timeout=25,
        )
        raw = out.read().decode("utf-8", errors="replace").strip()
        er = err.read().decode("utf-8", errors="replace").strip()
        if not raw:
            return {"ok": False, "error": er or "Не удалось запустить warp-ctl"}
        return json.loads(raw.splitlines()[-1])
    finally:
        ssh.close()


COUNTRY_FLAGS = {
    "US": "🇺🇸", "United States": "🇺🇸",
    "DE": "🇩🇪", "Germany": "🇩🇪",
    "NL": "🇳🇱", "Netherlands": "🇳🇱",
    "GB": "🇬🇧", "UK": "🇬🇧", "United Kingdom": "🇬🇧",
    "CA": "🇨🇦", "Canada": "🇨🇦",
    "FR": "🇫🇷", "France": "🇫🇷",
    "FI": "🇫🇮", "Finland": "🇫🇮",
    "SE": "🇸🇪", "Sweden": "🇸🇪",
    "CH": "🇨🇭", "Switzerland": "🇨🇭",
    "IT": "🇮🇹", "Italy": "🇮🇹",
    "CL": "🇨🇱", "Chile": "🇨🇱",
    "BR": "🇧🇷", "Brazil": "🇧🇷",
    "JP": "🇯🇵", "Japan": "🇯🇵",
    "SG": "🇸🇬", "Singapore": "🇸🇬",
    "RU": "🇷🇺", "Russia": "🇷🇺",
}


def format_country(cf_loc: str, google_country: str) -> str:
    label = google_country or cf_loc or "?"
    flag = COUNTRY_FLAGS.get(cf_loc, COUNTRY_FLAGS.get(google_country, "🌐"))
    return f"{flag} {label}"
