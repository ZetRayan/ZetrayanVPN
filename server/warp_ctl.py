#!/usr/bin/env python3
"""
/opt/vps-warp/warp_ctl.py
Контроллер пула зарубежных мостов (VLESS/XHTTP/gRPC/TCP из подписки) и WARP-слотов
на VPS для панели 3x-ui (Xray).
"""

from __future__ import annotations

import base64
import copy
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BASE_DIR = "/opt/vps-warp"
CFG_PATH = os.path.join(BASE_DIR, "config.json")
STATE_PATH = os.path.join(BASE_DIR, "state.json")
BACKUP_PATH = os.path.join(BASE_DIR, "xray_template_backup.json")
DB_PATH = "/etc/x-ui/x-ui.db"
XRAY_BIN = "/usr/local/x-ui/bin/xray-linux-amd64"
XRAY_ASSET = "/usr/local/x-ui/bin"

BLOCKED_LOCS = {"RU", "BY", "CN", "IR", "KP", "HK", "MO"}
BAD_GOOGLE_MARKERS = ("russia", "belarus", "china", "iran", "north korea", "hong kong", "macau")

BLOCKED_NAME_MARKERS = (
    "🇷🇺", "россия", "russia", "белые списки", "moscow", "москва",
    "спб", "беларусь", "belarus", "🇧🇾", "китай", "china", "🇨🇳",
    "гонконг", "hong kong", "🇭🇰",
)
PREFER_MARKERS = (
    "🇺🇸", "сша", "usa", "🇳🇱", "нидерланд", "🇩🇪", "герман",
    "🇨🇦", "канад", "🇬🇧", "великобрит", "🇫🇮", "финлянд",
    "🇸🇪", "швец", "🇨🇭", "швейцар", "🇫🇷", "франц", "🇮🇹", "итал", "🇨🇱", "чили",
)

DEFAULT_CONFIG = {
    "subscription_url": "",
    "happ_headers": {},
    "target_bridge_count": 4,
    "initial_warp_slots": 4,
    "exclude_hosts": [],
}


def load_config() -> dict:
    os.makedirs(BASE_DIR, exist_ok=True)
    if os.path.exists(CFG_PATH):
        try:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                d = json.load(f)
            merged = copy.deepcopy(DEFAULT_CONFIG)
            merged.update(d)
            return merged
        except Exception:
            pass
    with open(CFG_PATH, "w", encoding="utf-8") as f:
        json.dump(DEFAULT_CONFIG, f, ensure_ascii=False, indent=2)
    return copy.deepcopy(DEFAULT_CONFIG)


def load_state() -> dict:
    if os.path.exists(STATE_PATH):
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as f:
                d = json.load(f)
            d.setdefault("policy_mode", "active")
            return d
        except Exception:
            pass
    return {"bridges": [], "warps": [], "active_slot": 1, "active_bridge_idx": 0, "policy_mode": "active"}


def save_state(state: dict):
    os.makedirs(BASE_DIR, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_PATH)


def _b64_decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def _normalize_outbound(ob: dict) -> dict:
    res = copy.deepcopy(ob)
    proto = res.get("protocol", "vless")
    settings = res.get("settings", {})
    if proto == "vless" and "address" in settings and "vnext" not in settings:
        user_obj = {"id": settings.get("id", ""), "encryption": settings.get("encryption", "none")}
        if settings.get("flow"):
            user_obj["flow"] = settings["flow"]
        res["settings"] = {
            "vnext": [{
                "address": settings.get("address", ""),
                "port": int(settings.get("port", 443) or 443),
                "users": [user_obj],
            }]
        }
    return res


def _outbound_endpoint(ob: dict) -> tuple[str, int]:
    s2 = ob.get("settings", {})
    if "vnext" in s2 and s2["vnext"]:
        return s2["vnext"][0].get("address", ""), int(s2["vnext"][0].get("port", 443) or 443)
    if "servers" in s2 and s2["servers"]:
        return s2["servers"][0].get("address", ""), int(s2["servers"][0].get("port", 443) or 443)
    if "address" in s2:
        return s2.get("address", ""), int(s2.get("port", 443) or 443)
    return "", 443


def _parse_vless(uri: str) -> dict | None:
    parsed = urllib.parse.urlparse(uri)
    user_id = urllib.parse.unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    params = urllib.parse.parse_qs(parsed.query)
    remark = urllib.parse.unquote(parsed.fragment or "") or f"{host}:{port}"

    def p(k, default=""):
        v = params.get(k)
        return v[0] if v else default

    net = p("type", "tcp").lower()
    sec = p("security", "none").lower()
    user_obj = {"id": user_id, "encryption": p("encryption", "none")}
    if p("flow"):
        user_obj["flow"] = p("flow")
    stream = {"network": net, "security": sec}
    if sec == "reality":
        stream["realitySettings"] = {
            "serverName": p("sni", host),
            "fingerprint": p("fp", "chrome"),
            "publicKey": p("pbk", ""),
            "shortId": p("sid", ""),
            "spiderX": p("spx", "/"),
            "show": False,
        }
    elif sec == "tls":
        tls = {"serverName": p("sni", host), "fingerprint": p("fp", "chrome")}
        if p("alpn"):
            tls["alpn"] = [a.strip() for a in p("alpn").split(",") if a.strip()]
        if p("allowInsecure") in ("1", "true"):
            tls["allowInsecure"] = True
        stream["tlsSettings"] = tls
    if net == "xhttp":
        xh = {"path": p("path", "/"), "mode": p("mode", "auto")}
        if p("host"):
            xh["host"] = p("host")
        stream["xhttpSettings"] = xh
    elif net == "ws":
        ws = {"path": p("path", "/")}
        if p("host"):
            ws["headers"] = {"Host": p("host")}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": p("serviceName", p("path", "")), "multiMode": p("mode") == "multi"}
    return {
        "name": remark,
        "address": host,
        "port": int(port),
        "outbound": {
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": int(port), "users": [user_obj]}]},
            "streamSettings": stream,
        },
    }


def _parse_payload(text: str, exclude_hosts: set[str] | None = None) -> list[dict]:
    text = text.strip()
    if not text:
        return []
    excl = exclude_hosts or set()
    out = []
    if text.startswith("{") or text.startswith("["):
        try:
            data = json.loads(text)
            items = data if isinstance(data, list) else [data]
            for obj in items:
                if not isinstance(obj, dict):
                    continue
                raw_obs = obj.get("outbounds", [])
                proxy_obs = [
                    _normalize_outbound(ob)
                    for ob in raw_obs
                    if ob.get("protocol") not in ("freedom", "blackhole", "dns", "loopback")
                ]
                if not proxy_obs:
                    continue
                fb = next((ob for ob in proxy_obs if ob.get("tag") == "proxy-fallback-1"), None)
                ob = fb or proxy_obs[0]
                if ob.get("protocol") in ("hysteria", "hysteria2"):
                    continue
                addr, port = _outbound_endpoint(ob)
                if not addr or addr.lower() in excl:
                    continue
                name = obj.get("remarks") or f"{ob.get('protocol', 'vless')} {addr}:{port}"
                out.append({"name": name, "address": addr, "port": port, "outbound": ob})
            if out:
                return out
        except Exception:
            pass
    if not any(text.startswith(p) for p in ("vless://", "vmess://", "trojan://", "ss://")):
        try:
            dec = _b64_decode(text)
            if any(p in dec for p in ("vless://", "{")):
                return _parse_payload(dec, exclude_hosts=excl)
        except Exception:
            pass
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("vless://"):
            rec = _parse_vless(line)
            if rec and rec["address"].lower() not in excl:
                out.append(rec)
    return out


def _subnet_key(addr: str) -> str:
    parts = addr.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(parts[:3])
    return addr.lower()


def fetch_foreign_candidates(cfg: dict) -> list[dict]:
    raw_urls = list(cfg.get("subscription_urls") or [cfg.get("subscription_url", "")])
    urls = []
    for u in raw_urls:
        u = (u or "").strip()
        if not u or not u.startswith(("http://", "https://")) or any(ord(ch) > 127 for ch in u):
            continue
        if u not in urls:
            urls.append(u)

    if not urls:
        return []

    exclude_hosts = {str(h).strip().lower() for h in (cfg.get("exclude_hosts") or []) if str(h).strip()}
    parsed = []
    for u in urls:
        try:
            req = urllib.request.Request(u, headers=cfg.get("happ_headers") or {})
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
            items = _parse_payload(body, exclude_hosts=exclude_hosts)
            if items:
                parsed.extend(items)
                break
        except Exception:
            continue

    scored = []
    seen_ep = set()
    for rec in parsed:
        nm_l = rec["name"].lower()
        if any(m in nm_l for m in BLOCKED_NAME_MARKERS):
            continue
        if "автовыбор" in nm_l:
            continue
        ep = (rec["address"], rec["port"], rec["outbound"].get("streamSettings", {}).get("network", ""))
        if ep in seen_ep:
            continue
        seen_ep.add(ep)
        is_lte = 1 if "lte" in nm_l else 0
        pref = 0 if any(m in nm_l for m in PREFER_MARKERS) else 1
        net = rec["outbound"].get("streamSettings", {}).get("network", "")
        proto_score = 0 if net == "grpc" else (1 if net == "tcp" else 2)
        scored.append((is_lte, pref, proto_score, rec))

    def _is_apac_hk(rec_name: str) -> int:
        return 1 if any(k in rec_name.lower() for k in ("вьетнам", "корея", "сингапур", "япония", "малайзия", "австралия", "новая зеландия")) else 0

    scored.sort(key=lambda x: (_is_apac_hk(x[3]["name"]), x[0], x[1], x[2]))

    primary, secondary, seen_sub = [], [], set()
    for _, _, _, rec in scored:
        sk = _subnet_key(rec["address"])
        if sk not in seen_sub:
            seen_sub.add(sk)
            primary.append(rec)
        else:
            secondary.append(rec)
    return primary + secondary


def register_warp_account() -> dict:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    priv = X25519PrivateKey.generate()
    priv_b64 = base64.b64encode(
        priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).decode()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode()
    body = json.dumps({
        "key": pub_b64, "install_id": "", "fcm_token": "",
        "tos": "2024-01-01T00:00:00.000Z", "model": "PC", "type": "Android", "locale": "en_US",
    }).encode()
    req = urllib.request.Request(
        "https://api.cloudflareclient.com/v0a2158/reg",
        data=body,
        headers={"Content-Type": "application/json; charset=UTF-8", "User-Agent": "okhttp/3.12.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        d = json.loads(resp.read().decode())
    cfg = d["config"]
    raw_cid = base64.b64decode(cfg["client_id"])
    reserved = list(raw_cid[:3]) if len(raw_cid) >= 3 else [0, 0, 0]
    peer = cfg["peers"][0]
    return {
        "secretKey": priv_b64,
        "v4": cfg["interface"]["addresses"]["v4"],
        "v6": cfg["interface"]["addresses"]["v6"],
        "peerPub": peer["public_key"],
        "reserved": reserved,
    }


def _warp_outbound(tag: str, warp_rec: dict, bridge_tag: str) -> dict:
    return {
        "tag": tag,
        "protocol": "wireguard",
        "settings": {
            "secretKey": warp_rec["secretKey"],
            "address": [f"{warp_rec['v4']}/32"],
            "peers": [{
                "publicKey": warp_rec["peerPub"],
                "allowedIPs": ["0.0.0.0/0"],
                "endpoint": "162.159.192.1:2408",
                "keepAlive": 10,
            }],
            "reserved": warp_rec["reserved"],
            "mtu": 1280,
            "noKernelTun": True,
            "domainStrategy": "ForceIPv4",
        },
        "streamSettings": {"sockopt": {"dialerProxy": bridge_tag}},
    }


def _free_port() -> int:
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


COUNTRY_NAMES = {
    "US": "United States", "GB": "United Kingdom", "UK": "United Kingdom",
    "NL": "Netherlands", "DE": "Germany", "IT": "Italy", "FR": "France",
    "SE": "Sweden", "FI": "Finland", "CA": "Canada", "CH": "Switzerland",
    "AT": "Austria", "NO": "Norway", "ES": "Spain", "CZ": "Czechia",
    "GR": "Greece", "BR": "Brazil", "CL": "Chile", "AR": "Argentina",
    "MX": "Mexico", "CO": "Colombia", "SG": "Singapore", "JP": "Japan",
    "KR": "South Korea", "AU": "Australia", "NZ": "New Zealand",
    "MY": "Malaysia", "VN": "Vietnam", "AE": "UAE", "KZ": "Kazakhstan",
}


def _is_bad_google_country(pol_gl: str) -> bool:
    low = (pol_gl or "").strip().lower()
    if not low:
        return True
    return any(bad in low for bad in BAD_GOOGLE_MARKERS)


def _check_proxy_endpoints(bridge_port: int | None, warp_port: int) -> dict:
    res = {
        "ok": False, "bridge_ip": "", "warp_ip": "", "warp_v6": "",
        "cf_loc": "", "google_country": "", "policies_country": "", "ai_ok": False, "strict_google_ok": False,
        "latency_ms": 0, "error": "",
    }
    t0 = time.time()

    def _run_cf_trace():
        return subprocess.run(
            ["curl", "-4", "-sS", "--connect-timeout", "4", "--max-time", "6", "-x", f"http://127.0.0.1:{warp_port}", "https://www.cloudflare.com/cdn-cgi/trace"],
            capture_output=True, text=True,
        )

    def _run_bridge_ip():
        return subprocess.run(
            ["curl", "-4", "-sS", "--connect-timeout", "3", "--max-time", "5", "-x", f"http://127.0.0.1:{bridge_port}", "https://api.ipify.org"],
            capture_output=True, text=True,
        )

    if bridge_port is not None:
        with ThreadPoolExecutor(max_workers=2) as ex_init:
            f_br = ex_init.submit(_run_bridge_ip)
            f_tr = ex_init.submit(_run_cf_trace)
            r_b = f_br.result()
            r_tr = f_tr.result()
        res["bridge_ip"] = r_b.stdout.strip()
        if r_b.returncode != 0 or not res["bridge_ip"]:
            res["error"] = "Мост не отвечает"
            return res
    else:
        r_tr = _run_cf_trace()

    res["latency_ms"] = int((time.time() - t0) * 1000)
    if r_tr.returncode != 0 or not r_tr.stdout:
        res["error"] = "WARP через мост не поднялся"
        return res

    m_ip = re.search(r"ip=([^\s]+)", r_tr.stdout)
    m_loc = re.search(r"loc=([A-Z]{2})", r_tr.stdout)
    res["warp_ip"] = m_ip.group(1) if m_ip else ""
    res["cf_loc"] = m_loc.group(1) if m_loc else ""
    if "warp=off" in r_tr.stdout or not res["warp_ip"]:
        res["error"] = "Трафик идёт мимо WARP"
        return res

    if res["cf_loc"] in BLOCKED_LOCS:
        res["error"] = f"Неподходящая страна ({res['cf_loc']})"
        return res

    with ThreadPoolExecutor(max_workers=2) as ex_g:
        f_ai = ex_g.submit(
            subprocess.run,
            ["curl", "-4", "-sS", "--connect-timeout", "4", "--max-time", "6", "-x", f"http://127.0.0.1:{warp_port}", "https://generativelanguage.googleapis.com/v1beta/models?key=test"],
            capture_output=True, text=True,
        )
        f_gt = ex_g.submit(
            subprocess.run,
            ["curl", "-4", "-sSL", "-H", "Accept-Language: en-US,en;q=0.9", "--connect-timeout", "4", "--max-time", "6", "-x", f"http://127.0.0.1:{warp_port}", "https://policies.google.com/terms?hl=en"],
            capture_output=True, text=True,
        )
        r_ai = f_ai.result()
        r_gt = f_gt.result()

    ai_txt = r_ai.stdout.lower()
    if "location is not supported" in ai_txt or "not eligible" in ai_txt:
        res["error"] = f"Google AI заблокирован ({res['cf_loc'] or 'RU'})"
        res["google_country"] = "Russia" if res["cf_loc"] in ("", "RU") else COUNTRY_NAMES.get(res["cf_loc"], res["cf_loc"])
        return res
    if "api key not valid" in ai_txt or "api_key_invalid" in ai_txt:
        res["ai_ok"] = True
    else:
        res["error"] = f"Google AI недоступен ({r_ai.returncode or 'net'})"
        return res

    plain = re.sub(r"<[^>]+>", " ", r_gt.stdout)
    m_gl = re.search(r"Country version:\s*([A-Za-z ()'\-]+)", plain)
    pol_gl = re.split(r"\s{2,}", m_gl.group(1).strip())[0].strip() if m_gl else ""
    res["policies_country"] = pol_gl
    pol_bad = _is_bad_google_country(pol_gl)
    res["strict_google_ok"] = not pol_bad

    if pol_gl and not pol_bad:
        res["google_country"] = pol_gl
    else:
        cf_name = COUNTRY_NAMES.get(res["cf_loc"], res["cf_loc"] or "Foreign")
        res["google_country"] = f"{cf_name} (веб-Google: {pol_gl})" if pol_gl else f"{cf_name} (веб-Google: ?)"
    res["ok"] = True
    return res


def probe_pairs(pairs: list[dict]) -> list[dict]:
    if not pairs:
        return []
    inbounds, outbounds, rules = [], [], []
    ports = []
    for idx, p in enumerate(pairs):
        br_ob = copy.deepcopy(p["bridge_outbound"])
        btag = f"br_{idx}"
        br_ob["tag"] = btag
        outbounds.append(br_ob)

        bp = None
        if p.get("check_bridge", True):
            bp = _free_port()
            inbounds.append({"tag": f"in_b_{idx}", "listen": "127.0.0.1", "port": bp, "protocol": "http"})
            rules.append({"type": "field", "inboundTag": [f"in_b_{idx}"], "outboundTag": btag})

        wp = _free_port()
        wtag = f"w_{idx}"
        outbounds.append(_warp_outbound(wtag, p["warp_rec"], btag))
        inbounds.append({"tag": f"in_w_{idx}", "listen": "127.0.0.1", "port": wp, "protocol": "http"})
        rules.append({"type": "field", "inboundTag": [f"in_w_{idx}"], "outboundTag": wtag})
        ports.append((bp, wp))

    cfg = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["localhost"], "queryStrategy": "UseIPv4"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    tf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(cfg, tf)
    tf.close()
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = XRAY_ASSET
    proc = subprocess.Popen([XRAY_BIN, "run", "-c", tf.name], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        time.sleep(1.3)
        if proc.poll() is not None:
            return [{"ok": False, "error": f"xray test exited {proc.returncode}"}] * len(pairs)
        with ThreadPoolExecutor(max_workers=min(12, len(ports))) as ex:
            results = list(ex.map(lambda bw: _check_proxy_endpoints(bw[0], bw[1]), ports))
        return results
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            os.unlink(tf.name)
        except Exception:
            pass


def read_xui_template() -> dict:
    con = sqlite3.connect(DB_PATH)
    val = con.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()[0]
    con.close()
    return json.loads(val)


def _build_routing_rules() -> list[dict]:
    return [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
        {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"},
        {"type": "field", "network": "tcp,udp", "outboundTag": "warp-out"},
    ]


def apply_to_xui(bridges: list[dict], active_bridge_idx: int, active_warp: dict) -> tuple[bool, str]:
    tpl = read_xui_template()
    if not os.path.exists(BACKUP_PATH):
        with open(BACKUP_PATH, "w", encoding="utf-8") as f:
            json.dump(tpl, f, ensure_ascii=False, indent=2)

    kept = [
        ob for ob in tpl.get("outbounds", [])
        if ob.get("tag") not in ("warp-out", "warp-base", "eu-bridge") and not str(ob.get("tag", "")).startswith("bridge-")
    ]

    br_outbounds = []
    for idx, br in enumerate(bridges):
        ob = copy.deepcopy(br["outbound"])
        ob["tag"] = f"bridge-{idx}"
        br_outbounds.append(ob)

    active_btag = f"bridge-{active_bridge_idx}"
    warp_ob = _warp_outbound("warp-out", active_warp, active_btag)

    new_tpl = copy.deepcopy(tpl)
    new_tpl["outbounds"] = [warp_ob] + br_outbounds + kept
    new_tpl["dns"] = {"servers": ["localhost"], "queryStrategy": "UseIPv4"}
    new_tpl.pop("observatory", None)

    routing = copy.deepcopy(new_tpl.get("routing", {}))
    routing["domainStrategy"] = "AsIs"
    routing["rules"] = _build_routing_rules()
    new_tpl["routing"] = routing

    test_cfg = {
        "log": {"loglevel": "warning"},
        "dns": new_tpl["dns"],
        "inbounds": [{"tag": "socks-t", "listen": "127.0.0.1", "port": _free_port(), "protocol": "socks"}],
        "outbounds": new_tpl["outbounds"],
        "routing": new_tpl["routing"],
    }
    tf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(test_cfg, tf)
    tf.close()
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = XRAY_ASSET
    r_test = subprocess.run([XRAY_BIN, "run", "-test", "-c", tf.name], capture_output=True, text=True, env=env)
    os.unlink(tf.name)
    if r_test.returncode != 0:
        return False, f"Xray test failed: {(r_test.stderr + r_test.stdout)[-400:]}"

    con = sqlite3.connect(DB_PATH)
    con.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (json.dumps(new_tpl, ensure_ascii=False, indent=2),))
    con.commit()
    con.close()

    r_res = subprocess.run(["systemctl", "restart", "x-ui"], capture_output=True, text=True)
    if r_res.returncode != 0:
        return False, f"systemctl restart x-ui failed: {r_res.stderr}"
    time.sleep(1.2)
    r_act = subprocess.run(["systemctl", "is-active", "x-ui"], capture_output=True, text=True)
    if r_act.stdout.strip() != "active":
        return False, f"x-ui not active after restart: {r_act.stdout}"
    return True, "ok"


def ensure_initial_state(cfg: dict, state: dict) -> dict:
    if not state.get("bridges"):
        tpl = read_xui_template()
        br = next((ob for ob in tpl.get("outbounds", []) if ob.get("tag") in ("eu-bridge", "bridge-0")), None)
        if br:
            ep = _outbound_endpoint(br)
            state["bridges"] = [{
                "name": "bridge-0 (текущий)", "address": ep[0], "port": ep[1],
                "outbound": copy.deepcopy(br), "ok": True, "latency_ms": 0,
                "warp_ok": True, "strict_google_ok": True, "warp_ip": "", "cf_loc": "", "google_country": "", "last_check": 0,
            }]
    if not state.get("warps"):
        tpl = read_xui_template()
        w_cur = next((ob for ob in tpl.get("outbounds", []) if ob.get("tag") == "warp-out"), None)
        if w_cur:
            st = w_cur.get("settings", {})
            addrs = st.get("address", ["172.16.0.2/32"])
            state["warps"].append({
                "slot": 1,
                "secretKey": st.get("secretKey", ""),
                "v4": addrs[0].split("/")[0],
                "v6": addrs[1].split("/")[0] if len(addrs) > 1 else "",
                "peerPub": st.get("peers", [{}])[0].get("publicKey", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
                "reserved": st.get("reserved", [0, 0, 0]),
                "bridge_idx": 0, "last_ip_v4": "", "last_ip_v6": "",
                "cf_loc": "", "google_country": "", "strict_google_ok": True,
                "ok": True, "updated_at": int(time.time()),
            })
    target = int(cfg.get("initial_warp_slots", 4))
    existing_slots = {w["slot"] for w in state["warps"]}
    for s in range(1, target + 1):
        if s not in existing_slots:
            w = register_warp_account()
            b_idx = (s - 1) % max(1, len(state["bridges"]))
            state["warps"].append({
                "slot": s, **w, "bridge_idx": b_idx,
                "last_ip_v4": "", "last_ip_v6": "", "cf_loc": "", "google_country": "",
                "strict_google_ok": False, "ok": False, "updated_at": int(time.time()),
            })
            time.sleep(0.3)
    state["warps"].sort(key=lambda x: x["slot"])
    probe_pool = state.setdefault("probe_warps", [])
    if len(probe_pool) < 4:
        for _ in range(4 - len(probe_pool)):
            try:
                probe_pool.append(register_warp_account())
                save_state(state)
                time.sleep(0.8)
            except Exception:
                break
    state.setdefault("policy_mode", "active")
    state.setdefault("bad_endpoints", {})
    save_state(state)
    return state


def get_warp_by_slot(cfg: dict, state: dict, slot_num: int) -> dict:
    for w in state["warps"]:
        if int(w["slot"]) == int(slot_num):
            return w
    w = register_warp_account()
    b_idx = (int(slot_num) - 1) % max(1, len(state["bridges"]))
    rec = {
        "slot": int(slot_num), **w, "bridge_idx": b_idx,
        "last_ip_v4": "", "last_ip_v6": "", "cf_loc": "", "google_country": "",
        "strict_google_ok": False, "ok": False, "updated_at": int(time.time()),
    }
    state["warps"].append(rec)
    state["warps"].sort(key=lambda x: x["slot"])
    save_state(state)
    return rec


def cmd_auto_reconfigure(cfg: dict, state: dict) -> dict:
    state = ensure_initial_state(cfg, state)
    cands = fetch_foreign_candidates(cfg)
    if not cands:
        return {"ok": False, "error": "Не удалось получить кандидатов из подписки (проверьте subscription_url)"}
    now = int(time.time())
    bad_eps = {k: v for k, v in (state.get("bad_endpoints") or {}).items() if v > now}
    state["bad_endpoints"] = bad_eps

    prev_good = {f"{b.get('address','')}:{b.get('port','')}" for b in state.get("bridges", []) if b.get("strict_google_ok")}
    cands.sort(key=lambda c: (
        1 if f"{c['address']}:{c['port']}" in bad_eps else 0,
        0 if f"{c['address']}:{c['port']}" in prev_good else 1,
    ))

    act_s = int(state.get("active_slot", 1))
    inactive_warps = [w for w in state.get("warps", []) if int(w["slot"]) != act_s]
    probe_pool = list(state.get("probe_warps") or [])
    for w in inactive_warps:
        if len(probe_pool) >= 8:
            break
        if all(p.get("secretKey") != w.get("secretKey") for p in probe_pool):
            probe_pool.append(w)
    if not probe_pool:
        probe_pool = [state["warps"][0]]

    strict_chosen, fallback_chosen = [], []
    distinct_verified_ips = set()
    target = int(cfg.get("target_bridge_count", 4))
    batch_sz = max(1, min(len(probe_pool), 8))
    max_scan = min(len(cands), 48)

    for start in range(0, max_scan, batch_sz):
        batch = cands[start:start + batch_sz]
        pairs = [{"bridge_outbound": c["outbound"], "warp_rec": probe_pool[idx % len(probe_pool)], "check_bridge": True} for idx, c in enumerate(batch)]
        res_list = probe_pairs(pairs)
        for c, pr in zip(batch, res_list):
            ep_k = f"{c['address']}:{c['port']}"
            if not pr.get("ok"):
                err_s = str(pr.get("error", ""))
                if "Неподходящая страна" in err_s or "Google AI заблокирован" in err_s:
                    bad_eps[ep_k] = now + 3600
                elif "не поднялся" in err_s or "не отвечает" in err_s or "Google AI недоступен" in err_s:
                    bad_eps[ep_k] = now + 600
                continue
            item = {
                "name": c["name"], "address": c["address"], "port": c["port"],
                "outbound": c["outbound"], "ok": True, "latency_ms": pr["latency_ms"],
                "warp_ok": True, "warp_ip": pr["warp_ip"], "cf_loc": pr["cf_loc"],
                "google_country": pr["google_country"], "strict_google_ok": bool(pr.get("strict_google_ok")),
                "last_check": int(time.time()), "error": "",
            }
            if item["strict_google_ok"]:
                bad_eps.pop(ep_k, None)
                strict_chosen.append(item)
                distinct_verified_ips.add(pr["warp_ip"])
            else:
                bad_eps[ep_k] = now + 900
                fallback_chosen.append(item)
        if len(strict_chosen) >= target and len(distinct_verified_ips) >= min(2, target):
            break

    chosen = strict_chosen if strict_chosen else fallback_chosen
    if not chosen:
        return {"ok": False, "error": "Ни один узел из подписки не отдал рабочий зарубежный WARP — старый конфиг сохранён."}

    chosen.sort(key=lambda x: (
        0 if x.get("strict_google_ok") else 1,
        1 if (x.get("cf_loc") or "").upper() in ("KZ",) else 0,
        1 if "lte" in x.get("name", "").lower() else 0,
        x["latency_ms"],
    ))

    tier1_diff_country, tier2_diff_ip, tier3_rest = [], [], []
    seen_countries, seen_ips, seen_subs = set(), set(), set()
    for b in chosen:
        c_key = b.get("cf_loc") or b.get("google_country") or "?"
        ip_key = b["warp_ip"]
        sub_key = _subnet_key(b["address"])
        if c_key not in seen_countries and ip_key not in seen_ips:
            seen_countries.add(c_key)
            seen_ips.add(ip_key)
            seen_subs.add(sub_key)
            tier1_diff_country.append(b)
        elif ip_key not in seen_ips and sub_key not in seen_subs:
            seen_ips.add(ip_key)
            seen_subs.add(sub_key)
            tier2_diff_ip.append(b)
        elif ip_key not in seen_ips:
            seen_ips.add(ip_key)
            tier2_diff_ip.append(b)
        else:
            tier3_rest.append(b)

    ranked_pool = tier1_diff_country + tier2_diff_ip + tier3_rest
    final_bridges = ranked_pool[:max(target, 4)]
    backup_pool = [b for b in ranked_pool if b not in final_bridges]

    pairs = []
    for i, w in enumerate(state["warps"]):
        b_idx = i % len(final_bridges)
        w["bridge_idx"] = b_idx
        pairs.append({"bridge_outbound": final_bridges[b_idx]["outbound"], "warp_rec": w, "check_bridge": False})
    w_res = probe_pairs(pairs)

    for i, (w, pr) in enumerate(zip(state["warps"], w_res)):
        need_retry = (not pr.get("ok")) or (bool(strict_chosen) and not pr.get("strict_google_ok"))
        if need_retry:
            retry_cands = ([b for j, b in enumerate(final_bridges) if j != (i % len(final_bridges))] + backup_pool[:3])[:4]
            if retry_cands:
                r2_list = probe_pairs([{"bridge_outbound": rc["outbound"], "warp_rec": w, "check_bridge": False} for rc in retry_cands])
                best_pair = next(((rc, r2) for rc, r2 in zip(retry_cands, r2_list) if r2.get("ok") and r2.get("strict_google_ok")), None)
                if not best_pair and not pr.get("ok"):
                    best_pair = next(((rc, r2) for rc, r2 in zip(retry_cands, r2_list) if r2.get("ok")), None)
                if best_pair:
                    rc, pr = best_pair
                    if rc in final_bridges:
                        w["bridge_idx"] = final_bridges.index(rc)
                    elif i < len(final_bridges):
                        final_bridges[i] = rc
                        w["bridge_idx"] = i
                        if rc in backup_pool:
                            backup_pool.remove(rc)

        if pr.get("ok"):
            w["last_ip_v4"] = pr["warp_ip"]
            w["last_ip_v6"] = pr["warp_v6"]
            w["cf_loc"] = pr["cf_loc"]
            w["google_country"] = pr["google_country"]
            w["strict_google_ok"] = bool(pr.get("strict_google_ok"))
            w["ok"] = True
            w["updated_at"] = int(time.time())
        else:
            w["strict_google_ok"] = False
            w["ok"] = False

    active_slot = int(state.get("active_slot", 1))
    act_w = next((w for w in state["warps"] if w["slot"] == active_slot and w.get("ok") and w.get("strict_google_ok")), None)
    if not act_w:
        act_w = next((w for w in state["warps"] if w.get("ok") and w.get("strict_google_ok")), None)
    if not act_w:
        act_w = next((w for w in state["warps"] if w["slot"] == active_slot and w.get("ok")), None)
    if not act_w:
        act_w = next((w for w in state["warps"] if w.get("ok")), None)
    if not act_w:
        return {"ok": False, "error": "Ни один WARP-слот не прошёл проверку — старый конфиг сохранён."}

    act_b_idx = act_w["bridge_idx"] % len(final_bridges)
    ok_apply, err_apply = apply_to_xui(final_bridges, act_b_idx, act_w)
    if not ok_apply:
        return {"ok": False, "error": err_apply}

    state["bridges"] = final_bridges
    state["active_slot"] = act_w["slot"]
    state["active_bridge_idx"] = act_b_idx
    save_state(state)
    return {"ok": True, "state": _public_state(state)}


def cmd_check_bridges(cfg: dict, state: dict, auto_heal: bool = False) -> dict:
    state = ensure_initial_state(cfg, state)
    bridges = state.get("bridges", [])
    if not bridges:
        return {"ok": False, "error": "Нет мостов, запустите auto-reconfigure"}
    act_s = int(state.get("active_slot", 1))
    inactive_warps = [w for w in state.get("warps", []) if int(w["slot"]) != act_s]
    probe_pool = list(state.get("probe_warps") or [])
    for w in inactive_warps:
        if len(probe_pool) >= len(bridges):
            break
        if all(p.get("secretKey") != w.get("secretKey") for p in probe_pool):
            probe_pool.append(w)
    if not probe_pool:
        probe_pool = [state["warps"][0]]
    pairs = [{"bridge_outbound": b["outbound"], "warp_rec": probe_pool[idx % len(probe_pool)], "check_bridge": True} for idx, b in enumerate(bridges)]
    results = probe_pairs(pairs)
    now = int(time.time())
    bad_eps = state.setdefault("bad_endpoints", {})
    for i, (b, pr) in enumerate(zip(bridges, results)):
        b["ok"] = bool(pr.get("bridge_ip"))
        b["warp_ok"] = bool(pr.get("ok"))
        b["strict_google_ok"] = bool(pr.get("strict_google_ok"))
        b["latency_ms"] = pr.get("latency_ms", 0)
        b["warp_ip"] = pr.get("warp_ip", "")
        b["cf_loc"] = pr.get("cf_loc", "")
        b["google_country"] = pr.get("google_country", "")
        b["error"] = pr.get("error", "")
        b["last_check"] = now
        ep_k = f"{b.get('address','')}:{b.get('port','')}"
        err_s = str(b.get("error", ""))
        if "Неподходящая страна" in err_s or "Google AI заблокирован" in err_s:
            bad_eps[ep_k] = now + 3600
        elif "не поднялся" in err_s or "не отвечает" in err_s or "Google AI недоступен" in err_s:
            bad_eps[ep_k] = now + 600
        elif b["warp_ok"] and b["strict_google_ok"]:
            bad_eps.pop(ep_k, None)
        elif b["warp_ok"]:
            bad_eps[ep_k] = now + 900
        for w in state.get("warps", []):
            if int(w.get("bridge_idx", -1)) == i:
                w["ok"] = bool(pr.get("ok"))
                w["strict_google_ok"] = bool(pr.get("strict_google_ok"))
                if pr.get("warp_ip"):
                    w["last_ip_v4"] = pr["warp_ip"]
                    w["last_ip_v6"] = pr.get("warp_v6", "")
                    w["cf_loc"] = pr.get("cf_loc", "")
                    w["google_country"] = pr.get("google_country", "")

    act_idx = int(state.get("active_bridge_idx", 0))
    act_alive = (
        0 <= act_idx < len(bridges)
        and bridges[act_idx].get("warp_ok")
        and (bridges[act_idx].get("strict_google_ok") or not any(b.get("strict_google_ok") for b in bridges))
    )
    healed = False

    if auto_heal and not act_alive:
        alive_idx = next((i for i, b in enumerate(bridges) if b.get("warp_ok") and b.get("strict_google_ok")), None)
        if alive_idx is None:
            alive_idx = next((i for i, b in enumerate(bridges) if b.get("warp_ok")), None)
        if alive_idx is not None:
            act_slot = int(state.get("active_slot", 1))
            act_w = get_warp_by_slot(cfg, state, act_slot)
            chk = probe_pairs([{"bridge_outbound": bridges[alive_idx]["outbound"], "warp_rec": act_w, "check_bridge": False}])[0]
            if chk.get("ok") and (chk.get("strict_google_ok") or not any(b.get("strict_google_ok") for b in bridges)):
                ok_a, _ = apply_to_xui(bridges, alive_idx, act_w)
                if ok_a:
                    state["active_bridge_idx"] = alive_idx
                    act_w["bridge_idx"] = alive_idx
                    act_w["last_ip_v4"] = chk["warp_ip"]
                    act_w["cf_loc"] = chk["cf_loc"]
                    act_w["google_country"] = chk["google_country"]
                    act_w["strict_google_ok"] = bool(chk.get("strict_google_ok"))
                    act_w["ok"] = True
                    healed = True
        if not healed:
            rec_res = cmd_auto_reconfigure(cfg, state)
            if rec_res.get("ok"):
                return {"ok": True, "healed": True, "reconfigured": True, "state": rec_res["state"]}

    save_state(state)
    return {"ok": True, "healed": healed, "state": _public_state(state)}


def cmd_switch(cfg: dict, state: dict, slot_arg: str) -> dict:
    state = ensure_initial_state(cfg, state)
    bridges = state.get("bridges", [])
    if not bridges:
        return {"ok": False, "error": "Нет настроенных мостов"}

    cur_slot = int(state.get("active_slot", 1))
    if slot_arg == "keep":
        target_slot = cur_slot
    elif slot_arg == "next":
        slots = [w["slot"] for w in state["warps"]]
        if cur_slot in slots and len(slots) > 1:
            target_slot = slots[(slots.index(cur_slot) + 1) % len(slots)]
        else:
            target_slot = 1 if cur_slot != 1 else 2
    else:
        target_slot = int(slot_arg)

    w = get_warp_by_slot(cfg, state, target_slot)
    pref_b = int(w.get("bridge_idx", (target_slot - 1) % len(bridges))) % len(bridges)
    order = [pref_b] + [i for i in range(len(bridges)) if i != pref_b]
    batch_pairs = [{"bridge_outbound": bridges[bi]["outbound"], "warp_rec": w, "check_bridge": True} for bi in order]
    batch_res = probe_pairs(batch_pairs)
    chosen_b_idx = None
    chosen_pr = None
    for bi, pr in zip(order, batch_res):
        if pr.get("ok") and pr.get("strict_google_ok"):
            chosen_b_idx = bi
            chosen_pr = pr
            break

    rec_res = {}
    if chosen_b_idx is None:
        rec_res = cmd_auto_reconfigure(cfg, state)
        if rec_res.get("ok"):
            state = load_state()
            bridges = state["bridges"]
            w = get_warp_by_slot(cfg, state, target_slot)
            bi = int(w.get("bridge_idx", (target_slot - 1) % len(bridges))) % len(bridges)
            pr = probe_pairs([{"bridge_outbound": bridges[bi]["outbound"], "warp_rec": w, "check_bridge": True}])[0]
            if pr.get("ok"):
                chosen_b_idx = bi
                chosen_pr = pr
        if chosen_b_idx is None:
            fallback = next(((bi, pr) for bi, pr in zip(order, batch_res) if pr.get("ok")), None)
            if not fallback:
                return {"ok": False, "error": f"WARP #{target_slot} не вышел или заблокирован ({rec_res.get('error', 'нет чистых мостов')})."}
            chosen_b_idx, chosen_pr = fallback

    ok_apply, err_apply = apply_to_xui(bridges, chosen_b_idx, w)
    if not ok_apply:
        return {"ok": False, "error": err_apply}

    w["bridge_idx"] = chosen_b_idx
    w["last_ip_v4"] = chosen_pr["warp_ip"]
    w["last_ip_v6"] = chosen_pr["warp_v6"]
    w["cf_loc"] = chosen_pr["cf_loc"]
    w["google_country"] = chosen_pr["google_country"]
    w["strict_google_ok"] = bool(chosen_pr.get("strict_google_ok"))
    w["ok"] = True
    w["updated_at"] = int(time.time())
    state["active_slot"] = target_slot
    state["active_bridge_idx"] = chosen_b_idx
    save_state(state)
    return {
        "ok": True,
        "switched_to": target_slot,
        "warp_ip": chosen_pr["warp_ip"],
        "warp_v6": chosen_pr["warp_v6"],
        "cf_loc": chosen_pr["cf_loc"],
        "google_country": chosen_pr["google_country"],
        "bridge_name": bridges[chosen_b_idx]["name"],
        "state": _public_state(state),
    }


def _public_state(state: dict) -> dict:
    return {
        "active_slot": state.get("active_slot", 1),
        "active_bridge_idx": state.get("active_bridge_idx", 0),
        "policy_mode": state.get("policy_mode", "active"),
        "bridges": [
            {
                "idx": i, "name": b.get("name", ""), "address": b.get("address", ""),
                "port": b.get("port", 0), "ok": b.get("ok", False), "warp_ok": b.get("warp_ok", False),
                "strict_google_ok": b.get("strict_google_ok", True),
                "latency_ms": b.get("latency_ms", 0), "warp_ip": b.get("warp_ip", ""),
                "cf_loc": b.get("cf_loc", ""), "google_country": b.get("google_country", ""),
                "error": b.get("error", ""), "last_check": b.get("last_check", 0),
            }
            for i, b in enumerate(state.get("bridges", []))
        ],
        "warps": [
            {
                "slot": w["slot"], "bridge_idx": w.get("bridge_idx", 0),
                "ip_v4": w.get("last_ip_v4", ""), "ip_v6": w.get("last_ip_v6", ""),
                "cf_loc": w.get("cf_loc", ""), "google_country": w.get("google_country", ""),
                "strict_google_ok": w.get("strict_google_ok", True),
                "ok": w.get("ok", False), "updated_at": w.get("updated_at", 0),
            }
            for w in state.get("warps", [])
        ],
    }


def main():
    cfg = load_config()
    state = load_state()
    args = sys.argv[1:]
    cmd = args[0] if args else "status"

    if cmd == "status":
        state = ensure_initial_state(cfg, state)
        print(json.dumps({"ok": True, "state": _public_state(state)}, ensure_ascii=False))
    elif cmd == "probe-warps":
        state = ensure_initial_state(cfg, state)
        bridges = state.get("bridges", [])
        if not bridges:
            print(json.dumps({"ok": False, "error": "Нет мостов"}, ensure_ascii=False))
            return
        pairs = [{"bridge_outbound": bridges[int(w.get("bridge_idx", 0)) % len(bridges)]["outbound"], "warp_rec": w, "check_bridge": False} for w in state["warps"]]
        res = probe_pairs(pairs)
        for w, pr in zip(state["warps"], res):
            w["ok"] = bool(pr.get("ok"))
            w["strict_google_ok"] = bool(pr.get("strict_google_ok"))
            if pr.get("warp_ip"):
                w["last_ip_v4"] = pr["warp_ip"]
                w["last_ip_v6"] = pr["warp_v6"]
                w["cf_loc"] = pr["cf_loc"]
                w["google_country"] = pr["google_country"]
                w["updated_at"] = int(time.time())
        save_state(state)
        print(json.dumps({"ok": True, "state": _public_state(state)}, ensure_ascii=False))
    elif cmd == "check-bridges":
        print(json.dumps(cmd_check_bridges(cfg, state, auto_heal=False), ensure_ascii=False))
    elif cmd == "heal":
        print(json.dumps(cmd_check_bridges(cfg, state, auto_heal=True), ensure_ascii=False))
    elif cmd == "auto-reconfigure":
        print(json.dumps(cmd_auto_reconfigure(cfg, state), ensure_ascii=False))
    elif cmd == "switch":
        target = args[1] if len(args) > 1 else "next"
        print(json.dumps(cmd_switch(cfg, state, target), ensure_ascii=False))
    elif cmd == "add-warp":
        state = ensure_initial_state(cfg, state)
        next_slot = max([w["slot"] for w in state["warps"]], default=0) + 1
        w = get_warp_by_slot(cfg, state, next_slot)
        bridges = state.get("bridges", [])
        if bridges:
            bi = w["bridge_idx"] % len(bridges)
            pr = probe_pairs([{"bridge_outbound": bridges[bi]["outbound"], "warp_rec": w, "check_bridge": False}])[0]
            if pr.get("ok"):
                w["ok"] = True
                w["strict_google_ok"] = bool(pr.get("strict_google_ok"))
                w["last_ip_v4"] = pr["warp_ip"]
                w["last_ip_v6"] = pr["warp_v6"]
                w["cf_loc"] = pr["cf_loc"]
                w["google_country"] = pr["google_country"]
                save_state(state)
        print(json.dumps({"ok": True, "added_slot": next_slot, "state": _public_state(state)}, ensure_ascii=False))
    else:
        print(json.dumps({"ok": False, "error": f"Unknown command: {cmd}"}, ensure_ascii=False))


if __name__ == "__main__":
    main()
