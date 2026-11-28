import copy
import ipaddress
import os
import socket
import sys
import urllib.parse

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LISTS_DIR = os.path.join(BASE_DIR, "data", "lists")

PRIVATE_IPS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "geoip:private",
]

RULE_MODES = (
    ("only_any", "Только ВПН (По приоритету)"),
    ("only_cascade", "Только каскадный ВПН"),
    ("only_1", "Только для ВПН 1"),
    ("only_2", "Только для ВПН 2"),
    ("block", "Полная блокировка"),
    ("direct", "Без ВПН"),
)
VALID_RULE_MODES = {k for k, _ in RULE_MODES}

DEFAULT_ROUTING = {
    "cascade": True,       # True: ВПН 1 -> ВПН 2; False: работают параллельно
    "defaultVpn": "vpn-2", # Какой ВПН получает весь трафик по умолчанию: "vpn-1" или "vpn-2"
    "killSwitch": False,   # При выкл. обоих ВПН блокировать правила "Только ..." и "Полная блокировка"
    "remoteDns": "8.8.8.8",
    "directDns": "77.88.8.8",
    "domainStrategy": "IPIfNonMatch",
    "rules": [],
}


def re_split_patterns(raw_pattern: str) -> list[str]:
    out = []
    for line in str(raw_pattern or "").splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "//")):
            continue
        if s.startswith("regexp:"):
            out.append(s)
            continue
        for chunk in s.split(","):
            c = chunk.strip()
            if c:
                out.append(c)
    return out


def merge_routing_cfg(loaded: dict | None) -> dict:
    """Загружает настройки маршрутизации и аккуратно мигрирует старые форматы в единый список rules."""
    res = copy.deepcopy(DEFAULT_ROUTING)
    if not isinstance(loaded, dict):
        return res

    for key in ("cascade", "defaultVpn", "killSwitch", "remoteDns", "directDns", "domainStrategy"):
        if key in loaded:
            res[key] = copy.deepcopy(loaded[key])
    if res.get("defaultVpn") not in ("vpn-1", "vpn-2"):
        res["defaultVpn"] = "vpn-2"

    if isinstance(loaded.get("rules"), list):
        clean_rules = []
        seen = set()
        for r in loaded["rules"]:
            if not isinstance(r, dict):
                continue
            pat = str(r.get("pattern", "")).strip()
            mode = r.get("mode", "only_any")
            if mode not in VALID_RULE_MODES:
                mode = "only_any"
            if pat and (pat, mode) not in seen:
                seen.add((pat, mode))
                clean_rules.append({"pattern": pat, "mode": mode})
        res["rules"] = clean_rules
        return res

    # Миграция со старых списков (vpn1List, vpn2List, directList, blockList, customRules, perAppList)
    migrated: list[dict] = []
    seen = set()

    def _add(pat: str, mode: str) -> None:
        p = pat.strip()
        if p and (p, mode) not in seen:
            seen.add((p, mode))
            migrated.append({"pattern": p, "mode": mode})

    for item in loaded.get("blockList") or loaded.get("blockSites") or []:
        for p in re_split_patterns(item):
            _add(p, "block")
    for item in loaded.get("blockIp") or []:
        for p in re_split_patterns(item):
            _add(p, "block")
    for item in loaded.get("vpn2List") or []:
        for p in re_split_patterns(item):
            _add(p, "only_2")
    for item in loaded.get("vpn1List") or []:
        for p in re_split_patterns(item):
            _add(p, "only_1")
    for item in loaded.get("directList") or loaded.get("perAppList") or []:
        for p in re_split_patterns(item):
            _add(p, "direct")
    for item in loaded.get("directSites") or []:
        if item != "geosite:private":
            for p in re_split_patterns(item):
                _add(p, "direct")

    if migrated:
        res["rules"] = migrated
    return res


def classify_mixed_entry(raw_item: str) -> tuple[str, str] | None:
    """Автоматически определяет тип записи: сайт/домен, IP/CIDR или программа (.exe/процесс)."""
    s = raw_item.strip()
    if not s or s.startswith(("#", "//")):
        return None

    low = s.lower()
    if low.startswith(("app:", "process:")):
        val = s.split(":", 1)[1].strip()
        return ("app", val) if val else None

    if low.startswith("geoip:"):
        return ("ip", s)

    if low.startswith(("geosite:", "domain:", "full:", "keyword:", "regexp:")):
        return ("domain", s)

    try:
        ipaddress.ip_network(s, strict=False)
        return ("ip", s)
    except ValueError:
        pass

    if low.endswith(".exe") or "\\" in s or (len(s) >= 2 and s[1] == ":"):
        return ("app", s)

    if low.startswith(("http://", "https://")):
        host = urllib.parse.urlparse(s).hostname
        return ("domain", host) if host else None

    if s.startswith("*.") and len(s) > 2:
        return ("domain", f"domain:{s[2:]}")

    return ("domain", s)


def _extract_server_host_and_ip(outbound: dict) -> tuple[str, str | None]:
    settings = outbound.get("settings", {})
    addr = ""
    if "vnext" in settings and settings["vnext"]:
        addr = settings["vnext"][0].get("address", "")
    elif "servers" in settings and settings["servers"]:
        addr = settings["servers"][0].get("address", "")
    elif "address" in settings:
        addr = settings.get("address", "")
    if not addr:
        return "", None
    try:
        socket.inet_aton(addr)
        return addr, addr
    except OSError:
        try:
            ip = socket.gethostbyname(addr)
            return addr, ip
        except Exception:
            return addr, None


def _clean_outbound(ob: dict, tag: str) -> dict:
    res = copy.deepcopy(ob)
    res["tag"] = tag
    ss = res.get("streamSettings", {})
    if "realitySettings" in ss and ss["realitySettings"].get("mldsa65Verify") is None:
        ss["realitySettings"].pop("mldsa65Verify", None)
    if "sockopt" in ss and isinstance(ss["sockopt"], dict):
        ss["sockopt"].pop("dialerProxy", None)
    return res


def resolve_list_file_path(spec: str) -> str:
    """Преобразует @file:имя.txt в путь к файлу списка."""
    rel = spec[6:].strip() if spec.startswith("@file:") else spec.strip()
    if os.path.isabs(rel):
        return rel
    return os.path.join(LISTS_DIR, rel)


def expand_rule_pattern(raw_pattern: str) -> list[str]:
    """Разворачивает обычную строку или @file:<name>.txt в список элементов."""
    s = str(raw_pattern or "").strip()
    if s.startswith("@file:"):
        fpath = resolve_list_file_path(s)
        if not os.path.isfile(fpath):
            return []
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                return re_split_patterns(f.read())
        except Exception:
            return []
    return re_split_patterns(s)


def _normalize_xray_process(val: str) -> list[str]:
    """Приводит путь/имя процесса к формату Xray (прямые слеши `/` + вариант без `.exe` для имени)."""
    p = val.strip().replace("\\", "/")
    if not p:
        return []
    if "/" in p:
        return [p]
    if p.lower().endswith(".exe"):
        return [p[:-4], p]
    return [p, f"{p}.exe"]


def _flush_group_vals(kind: str, vals: list[str]) -> list[str]:
    if kind != "app":
        return vals
    out: list[str] = []
    for v in vals:
        for item in _normalize_xray_process(v):
            if item not in out:
                out.append(item)
    return out


def _resolve_rule_target(
    mode: str,
    available_vpn_tags: set[str],
    cascade: bool = True,
    default_vpn: str = "vpn-2",
) -> str:
    has_v1 = "vpn-1" in available_vpn_tags
    has_v2 = "vpn-2" in available_vpn_tags
    if mode == "block":
        return "block"
    if mode == "direct":
        return "direct"
    if mode == "only_cascade":
        return "vpn-2" if (cascade and has_v1 and has_v2) else "block"
    if mode == "only_2":
        return "vpn-2" if has_v2 else "block"
    if mode == "only_1":
        return "vpn-1" if has_v1 else "block"
    if mode == "only_any":
        if default_vpn == "vpn-1":
            if has_v1:
                return "vpn-1"
            if has_v2:
                return "vpn-2"
        else:
            if has_v2:
                return "vpn-2"
            if has_v1:
                return "vpn-1"
        return "block"
    return "block"


def has_blocking_rules(routing_cfg: dict) -> bool:
    """Проверяет, есть ли правила 'Только ...' или 'Полная блокировка'."""
    cfg = merge_routing_cfg(routing_cfg)
    for r in cfg.get("rules") or []:
        if r.get("mode") in ("only_any", "only_cascade", "only_1", "only_2", "block"):
            for item in expand_rule_pattern(r.get("pattern", "")):
                if classify_mixed_entry(item):
                    return True
    return False


def _emit_route_rule(rules: list[dict], rule_fields: dict, target: str, balancer_tags: dict[str, str]) -> None:
    rule = dict(rule_fields)
    if target in balancer_tags:
        rule["balancerTag"] = balancer_tags[target]
    else:
        rule["outboundTag"] = target
    rules.append(rule)


def build_xray_config(
    slot1_server: dict | None,
    slot2_server: dict | None,
    routing_cfg: dict,
    tunnel_mode: str = "tun",  # "tun" | "local_only"
    socks_port: int = 20808,
    http_port: int = 20809,
    allow_killswitch_only: bool = False,
) -> dict:
    cfg = merge_routing_cfg(routing_cfg)
    if not slot1_server and not slot2_server and not allow_killswitch_only:
        raise ValueError("Не выбран ни один сервер (ни в ВПН 1, ни в ВПН 2).")

    cascade = bool(cfg.get("cascade", True))
    default_vpn = cfg.get("defaultVpn", "vpn-2")
    if default_vpn not in ("vpn-1", "vpn-2"):
        default_vpn = "vpn-2"
    outbounds = []
    available_vpn_tags: set[str] = set()
    balancer_tags: dict[str, str] = {}
    balancers: list[dict] = []
    observatory_selectors: list[str] = []
    direct_entry_ips: list[str] = []
    hosts: dict[str, str] = {}

    def _register_entry(ob: dict) -> None:
        h, ip = _extract_server_host_and_ip(ob)
        if h and ip and h != ip:
            hosts[h] = ip
        if ip and ip not in direct_entry_ips:
            direct_entry_ips.append(ip)

    def _add_slot(slot_srv: dict, slot_tag: str, dialer_proxy: str | None = None, allow_pool: bool = True) -> None:
        pool = slot_srv.get("pool_outbounds") or []
        if allow_pool and len(pool) > 1:
            prefix = f"{slot_tag}-p"
            for idx, raw_ob in enumerate(pool):
                ob = _clean_outbound(raw_ob, f"{prefix}{idx}")
                if dialer_proxy:
                    ob.setdefault("streamSettings", {}).setdefault("sockopt", {})["dialerProxy"] = dialer_proxy
                else:
                    _register_entry(ob)
                outbounds.append(ob)
            bal_tag = f"bal-{slot_tag}"
            balancers.append({
                "tag": bal_tag,
                "selector": [prefix],
                "fallbackTag": f"{prefix}0",
                "strategy": {"type": "leastPing"},
            })
            observatory_selectors.append(prefix)
            balancer_tags[slot_tag] = bal_tag
        else:
            src_ob = pool[0] if pool else slot_srv["outbound"]
            ob = _clean_outbound(src_ob, slot_tag)
            if dialer_proxy:
                ob.setdefault("streamSettings", {}).setdefault("sockopt", {})["dialerProxy"] = dialer_proxy
            else:
                _register_entry(ob)
            outbounds.append(ob)
        available_vpn_tags.add(slot_tag)

    if slot1_server and slot2_server:
        if cascade:
            _add_slot(slot2_server, "vpn-2", dialer_proxy="vpn-1", allow_pool=True)
            _add_slot(slot1_server, "vpn-1", dialer_proxy=None, allow_pool=False)
        else:
            _add_slot(slot2_server, "vpn-2", dialer_proxy=None, allow_pool=True)
            _add_slot(slot1_server, "vpn-1", dialer_proxy=None, allow_pool=True)
        default_tag = "vpn-1" if default_vpn == "vpn-1" else "vpn-2"
    elif slot2_server:
        _add_slot(slot2_server, "vpn-2", dialer_proxy=None, allow_pool=True)
        default_tag = "vpn-2"
    elif slot1_server:
        _add_slot(slot1_server, "vpn-1", dialer_proxy=None, allow_pool=True)
        default_tag = "vpn-1"
    else:
        default_tag = "direct"

    outbounds.append({"protocol": "freedom", "settings": {"domainStrategy": "UseIP"}, "tag": "direct"})
    outbounds.append({"protocol": "blackhole", "settings": {"response": {"type": "http"}}, "tag": "block"})
    outbounds.append({"protocol": "dns", "tag": "dns-out"})

    # Inbounds
    inbounds = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        },
        {
            "tag": "http-in",
            "listen": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        },
    ]

    remote_dns = cfg.get("remoteDns") or "8.8.8.8"
    direct_dns = cfg.get("directDns") or ""

    if tunnel_mode == "tun":
        inbounds.insert(0, {
            "tag": "tun-in",
            "port": 0,
            "protocol": "tun",
            "settings": {
                "name": "zetrayan-tun",
                "mtu": 1500,
                "gateway": ["172.29.0.1/30"],
                "dns": [remote_dns],
                "autoSystemRoutingTable": ["0.0.0.0/0"],
                "autoOutboundsInterface": "auto",
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        })

    # Сбор правил из единого списка (сохраняем точный порядок сверху вниз)
    parsed_entries: list[tuple[str, str, str]] = []
    direct_domains: list[str] = []
    for r in cfg.get("rules") or []:
        mode = r.get("mode", "only_any")
        target = _resolve_rule_target(mode, available_vpn_tags, cascade=cascade, default_vpn=default_vpn)
        for item in expand_rule_pattern(r.get("pattern", "")):
            classified = classify_mixed_entry(item)
            if not classified:
                continue
            kind, val = classified
            parsed_entries.append((kind, val, target))
            if target == "direct" and kind == "domain" and val not in direct_domains:
                direct_domains.append(val)

    # DNS
    direct_dns_domains = list(dict.fromkeys(["geosite:private"] + direct_domains))

    if not available_vpn_tags:
        dns_servers: list[dict] = [{"address": direct_dns or remote_dns, "skipFallback": False}]
    else:
        dns_servers = [{"address": remote_dns, "skipFallback": False}]
        if direct_dns and direct_dns_domains:
            dns_servers.append({
                "address": direct_dns,
                "domains": direct_dns_domains,
                "skipFallback": True,
            })

    rules: list[dict] = []

    # 1. Защита от петель + перехват DNS в TUN + локальные сети
    if direct_entry_ips:
        rules.append({"type": "field", "ip": [f"{ip}/32" for ip in direct_entry_ips], "outboundTag": "direct"})
    if tunnel_mode == "tun":
        rules.append({"type": "field", "process": ["self/", "xray-client", "xray-client.exe"], "outboundTag": "direct"})
        rules.append({"type": "field", "inboundTag": ["tun-in"], "port": 53, "outboundTag": "dns-out"})
    rules.append({"type": "field", "ip": PRIVATE_IPS, "outboundTag": "direct"})
    rules.append({"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"})

    # 2. Специальные маршруты из единого списка (группируем соседние однотипные записи для компактности)
    field_key = {"app": "process", "domain": "domain", "ip": "ip"}
    cur_group: tuple[str, str] | None = None
    cur_vals: list[str] = []

    def _flush_group() -> None:
        nonlocal cur_group, cur_vals
        if cur_group and cur_vals:
            kind, target = cur_group
            _emit_route_rule(rules, {"type": "field", field_key[kind]: _flush_group_vals(kind, cur_vals)}, target, balancer_tags)
        cur_group = None
        cur_vals = []

    for kind, val, target in parsed_entries:
        if cur_group == (kind, target):
            if val not in cur_vals:
                cur_vals.append(val)
        else:
            _flush_group()
            cur_group = (kind, target)
            cur_vals = [val]
    _flush_group()

    # 3. Всё остальное по дефолту: сначала ВПН 2 -> потом ВПН 1 -> потом Без ВПН
    _emit_route_rule(rules, {"type": "field", "network": "tcp,udp"}, default_tag, balancer_tags)

    routing_obj: dict = {
        "domainStrategy": cfg.get("domainStrategy", "IPIfNonMatch"),
        "rules": rules,
    }
    if balancers:
        routing_obj["balancers"] = balancers

    result: dict = {
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": hosts,
            "queryStrategy": "UseIPv4",
            "servers": dns_servers,
            "tag": "dns_out",
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing_obj,
    }
    if observatory_selectors:
        result["observatory"] = {
            "subjectSelector": observatory_selectors,
            "probeURL": "https://www.gstatic.com/generate_204",
            "probeInterval": "1m",
            "enableConcurrency": False,
        }
    return result
