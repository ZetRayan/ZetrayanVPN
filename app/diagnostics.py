import json
import os
import socket
import ssl
import subprocess
import time
import urllib.request

from app.config_builder import build_xray_config, DEFAULT_ROUTING


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check_tcp_ping(host: str, port: int, timeout: float = 3.0) -> tuple[bool, int | str]:
    t0 = time.time()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True, int((time.time() - t0) * 1000)
    except Exception as e:
        return False, str(e)


def check_tls_handshake(server: dict, timeout: float = 4.0) -> tuple[bool, int | str]:
    ob = server.get("outbound", {})
    ss = ob.get("streamSettings", {})
    sec = ss.get("security", "none")
    host = server.get("address", "")
    port = int(server.get("port", 443))

    if sec not in ("tls", "reality"):
        return check_tcp_ping(host, port, timeout)

    sni = (
        ss.get("realitySettings", {}).get("serverName")
        or ss.get("tlsSettings", {}).get("serverName")
        or host
    )
    ctx = ssl.create_default_context()
    if sec == "reality" or ss.get("tlsSettings", {}).get("allowInsecure"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    t0 = time.time()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        with ctx.wrap_socket(sock, server_hostname=sni):
            return True, int((time.time() - t0) * 1000)
    except Exception as e:
        return False, str(e)


def check_proxy_204(xray_bin: str, server: dict, test_url: str = "https://www.gstatic.com/generate_204") -> tuple[bool, int | str]:
    socks_port = _free_port()
    http_port = _free_port()
    cfg = build_xray_config(server, None, DEFAULT_ROUTING, tunnel_mode="local_only", socks_port=socks_port, http_port=http_port)

    tmp_path = os.path.join(os.environ.get("TEMP", "."), f"z_ping_{http_port}.json")
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    creationflags = 0x08000000 if os.name == "nt" else 0
    proc = subprocess.Popen([xray_bin, "run", "-c", tmp_path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=creationflags)
    try:
        time.sleep(1.0)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }))
        t0 = time.time()
        req = urllib.request.Request(test_url, headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=7) as resp:
            dt = int((time.time() - t0) * 1000)
            return True, f"{dt} мс (HTTP {resp.status})"
    except Exception as e:
        return False, str(e)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def check_external_ip(http_port: int | None = None) -> str:
    try:
        if http_port:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({
                "http": f"http://127.0.0.1:{http_port}",
                "https": f"http://127.0.0.1:{http_port}",
            }))
        else:
            opener = urllib.request.build_opener()
        req = urllib.request.Request("https://api.ipify.org", headers={"User-Agent": "curl/8.0"})
        with opener.open(req, timeout=6) as resp:
            return resp.read().decode("utf-8", errors="ignore").strip()
    except Exception as e:
        return f"Ошибка: {e}"
