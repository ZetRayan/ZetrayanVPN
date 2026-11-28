import base64
import json
import urllib.parse
import urllib.request
import uuid


def _b64_decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def make_server_record(name: str, protocol: str, address: str, port: int, outbound: dict, raw: str = "", source: str = "manual") -> dict:
    return {
        "id": str(uuid.uuid4())[:8],
        "name": name or f"{protocol}://{address}:{port}",
        "protocol": protocol.upper(),
        "address": address,
        "port": int(port),
        "outbound": outbound,
        "raw": raw,
        "source": source,
        "ping_text": "—",
    }


def parse_vless(uri: str, source: str = "manual") -> dict:
    parsed = urllib.parse.urlparse(uri)
    user_id = urllib.parse.unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    params = urllib.parse.parse_qs(parsed.query)
    remark = urllib.parse.unquote(parsed.fragment or "") or f"{host}:{port}"

    def p(key, default=""):
        vals = params.get(key)
        return vals[0] if vals else default

    net = p("type", "tcp").lower()
    security = p("security", "none").lower()
    encryption = p("encryption", "none")
    flow = p("flow", "")

    user_obj = {"id": user_id, "encryption": encryption}
    if flow:
        user_obj["flow"] = flow

    stream = {"network": net, "security": security}

    if security == "reality":
        stream["realitySettings"] = {
            "serverName": p("sni", host),
            "fingerprint": p("fp", "chrome"),
            "publicKey": p("pbk", ""),
            "shortId": p("sid", ""),
            "spiderX": p("spx", "/"),
            "show": False,
        }
    elif security == "tls":
        tls = {
            "serverName": p("sni", host),
            "fingerprint": p("fp", "chrome"),
        }
        alpn = p("alpn", "")
        if alpn:
            tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        if p("allowInsecure", "") in ("1", "true"):
            tls["allowInsecure"] = True
        stream["tlsSettings"] = tls

    if net == "xhttp":
        xhttp = {
            "path": p("path", "/"),
            "mode": p("mode", "auto"),
        }
        h = p("host", "")
        if h:
            xhttp["host"] = h
        extra = p("extra", "")
        if extra:
            try:
                extra_obj = json.loads(extra)
                if isinstance(extra_obj, dict):
                    xhttp.update({k: v for k, v in extra_obj.items() if k not in xhttp or k == "mode"})
            except Exception:
                pass
        stream["xhttpSettings"] = xhttp
    elif net == "ws":
        ws = {"path": p("path", "/")}
        h = p("host", "")
        if h:
            ws["headers"] = {"Host": h}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {
            "serviceName": p("serviceName", p("path", "")),
            "multiMode": p("mode", "") == "multi",
        }
    elif net == "httpupgrade":
        hu = {"path": p("path", "/")}
        h = p("host", "")
        if h:
            hu["host"] = h
        stream["httpupgradeSettings"] = hu
    elif net == "tcp":
        header_type = p("headerType", "none")
        if header_type and header_type != "none":
            stream["tcpSettings"] = {"header": {"type": header_type}}

    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [user_obj],
            }]
        },
        "streamSettings": stream,
    }
    return make_server_record(remark, f"VLESS/{net.upper()}", host, port, outbound, uri, source)


def parse_trojan(uri: str, source: str = "manual") -> dict:
    parsed = urllib.parse.urlparse(uri)
    password = urllib.parse.unquote(parsed.username or "")
    host = parsed.hostname or ""
    port = parsed.port or 443
    params = urllib.parse.parse_qs(parsed.query)
    remark = urllib.parse.unquote(parsed.fragment or "") or f"{host}:{port}"

    def p(key, default=""):
        vals = params.get(key)
        return vals[0] if vals else default

    net = p("type", "tcp").lower()
    security = p("security", "tls").lower()
    stream = {"network": net, "security": security}
    if security == "tls":
        stream["tlsSettings"] = {"serverName": p("sni", host), "fingerprint": p("fp", "chrome")}
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": p("sni", host),
            "fingerprint": p("fp", "chrome"),
            "publicKey": p("pbk", ""),
            "shortId": p("sid", ""),
            "spiderX": p("spx", "/"),
        }
    if net == "ws":
        ws = {"path": p("path", "/")}
        if p("host", ""):
            ws["headers"] = {"Host": p("host", "")}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": p("serviceName", "")}

    outbound = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": host, "port": port, "password": password}]},
        "streamSettings": stream,
    }
    return make_server_record(remark, f"TROJAN/{net.upper()}", host, port, outbound, uri, source)


def parse_vmess(uri: str, source: str = "manual") -> dict:
    raw_b64 = uri[len("vmess://"):].strip()
    data = json.loads(_b64_decode(raw_b64))
    host = data.get("add", "")
    port = int(data.get("port", 443))
    uid = data.get("id", "")
    aid = int(data.get("aid", 0))
    net = (data.get("net") or "tcp").lower()
    tls = (data.get("tls") or "").lower()
    remark = data.get("ps") or f"{host}:{port}"

    stream = {"network": net, "security": "tls" if tls == "tls" else "none"}
    if tls == "tls":
        stream["tlsSettings"] = {"serverName": data.get("sni") or data.get("host") or host, "fingerprint": data.get("fp", "chrome")}
    if net == "ws":
        ws = {"path": data.get("path") or "/"}
        if data.get("host"):
            ws["headers"] = {"Host": data["host"]}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": data.get("path") or ""}

    outbound = {
        "protocol": "vmess",
        "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid, "alterId": aid, "security": data.get("scy", "auto")}]}]},
        "streamSettings": stream,
    }
    return make_server_record(remark, f"VMESS/{net.upper()}", host, port, outbound, uri, source)


def parse_ss(uri: str, source: str = "manual") -> dict:
    parsed = urllib.parse.urlparse(uri)
    remark = urllib.parse.unquote(parsed.fragment or "")
    userinfo = parsed.username or ""
    if parsed.password:
        method = urllib.parse.unquote(userinfo)
        password = urllib.parse.unquote(parsed.password)
    else:
        decoded = _b64_decode(userinfo)
        method, password = decoded.split(":", 1)
    host = parsed.hostname or ""
    port = parsed.port or 8388
    outbound = {
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]},
    }
    return make_server_record(remark or f"SS {host}:{port}", "SS", host, port, outbound, uri, source)


def _normalize_outbound(ob: dict) -> dict:
    res = dict(ob)
    proto = res.get("protocol", "vless")
    settings = res.get("settings", {})
    if proto == "vless" and "address" in settings and "vnext" not in settings:
        user_obj = {"id": settings.get("id", ""), "encryption": settings.get("encryption", "none")}
        if settings.get("flow"):
            user_obj["flow"] = settings["flow"]
        res["settings"] = {
            "vnext": [{
                "address": settings.get("address", ""),
                "port": int(settings.get("port", 443)),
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


def parse_xray_json_item(obj: dict, source: str = "manual") -> dict | None:
    raw_obs = obj.get("outbounds", [])
    proxy_obs = [
        _normalize_outbound(ob)
        for ob in raw_obs
        if ob.get("protocol") not in ("freedom", "blackhole", "dns", "loopback")
    ]
    if not proxy_obs:
        return None

    # Для профилей LTE с fallback (proxy-primary-1 + proxy-fallback-1) берём целевой узел страны (proxy-fallback-1)
    fallback_ob = next((ob for ob in proxy_obs if ob.get("tag") == "proxy-fallback-1"), None)
    pool_outbounds: list[dict] = []

    if fallback_ob is not None:
        proxy_ob = fallback_ob
    else:
        # Для пулов АВТОВЫБОР (proxy-lte-* или >1 узлов с balancers) сохраняем весь пул
        lte_obs = [ob for ob in proxy_obs if str(ob.get("tag", "")).startswith("proxy-lte-")]
        if lte_obs:
            pool_outbounds = lte_obs
            proxy_ob = lte_obs[0]
        elif len(proxy_obs) > 1 and obj.get("routing", {}).get("balancers"):
            # Если первый узел это общий proxy-wifi-1 (194.156.98.1), но в пуле есть другие — в качестве fallback-узла ставим рабочий, но сохраняем весь пул
            pool_outbounds = proxy_obs
            proxy_ob = proxy_obs[0]
        else:
            proxy_ob = proxy_obs[0]

    proto = proxy_ob.get("protocol", "vless")
    addr, port = _outbound_endpoint(proxy_ob)
    net = proxy_ob.get("streamSettings", {}).get("network", "tcp").upper()
    proto_label = f"{proto.upper()}/AUTO({len(pool_outbounds)})" if pool_outbounds else f"{proto.upper()}/{net}"
    name = obj.get("remarks") or f"{proto.upper()} {addr}:{port}"
    rec = make_server_record(name, proto_label, addr, port, proxy_ob, json.dumps(obj, ensure_ascii=False), source)
    if pool_outbounds:
        rec["pool_outbounds"] = pool_outbounds
    return rec


def parse_text_payload(text: str, source: str = "manual") -> list[dict]:
    text = text.strip()
    if not text:
        return []

    results = []
    # Try JSON array or object first
    if text.startswith("{") or text.startswith("["):
        try:
            data = json.loads(text)
            items = data if isinstance(data, list) else [data]
            for item in items:
                if isinstance(item, dict):
                    rec = parse_xray_json_item(item, source)
                    if rec:
                        results.append(rec)
            if results:
                return results
        except Exception:
            pass

    # If not direct links, try base64 decode
    if not any(text.startswith(p) for p in ("vless://", "vmess://", "trojan://", "ss://")):
        try:
            decoded = _b64_decode(text)
            if any(p in decoded for p in ("vless://", "vmess://", "trojan://", "ss://", "{")):
                return parse_text_payload(decoded, source)
        except Exception:
            pass

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            if line.startswith("vless://"):
                results.append(parse_vless(line, source))
            elif line.startswith("trojan://"):
                results.append(parse_trojan(line, source))
            elif line.startswith("vmess://"):
                results.append(parse_vmess(line, source))
            elif line.startswith("ss://"):
                results.append(parse_ss(line, source))
        except Exception:
            continue
    return results


def fetch_subscription(url: str, user_agent: str | None = None) -> list[dict]:
    from app.happ_ids import get_happ_headers

    headers = dict(get_happ_headers())
    if user_agent:
        headers["User-Agent"] = user_agent
    req = urllib.request.Request(url.strip(), headers=headers)
    with urllib.request.urlopen(req, timeout=12) as resp:
        body = resp.read().decode("utf-8", errors="ignore")
    return parse_text_payload(body, source=url.strip())
