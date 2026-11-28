"""
app/happ_ids.py
Динамически извлекает идентификатор Happ (User-Agent) и идентификатор устройства (X-HWID)
из установленного Happ (Qt6Core.dll, Happ.exe) и реестра Windows для запросов подписок.
"""

from __future__ import annotations

import ctypes
import locale
import os
import re
import winreg
from functools import lru_cache
from pathlib import Path

DEFAULT_HAPP_DIR = Path(r"C:\Program Files\FlyFrogLLC\Happ")
REG_SUBS_PATH = r"Software\Happ\OrganizationDefaults\Preferences\Subscriptions"
REG_CRYPTO_PATH = r"SOFTWARE\Microsoft\Cryptography"


def _find_happ_dir() -> Path:
    if (DEFAULT_HAPP_DIR / "Happ.exe").is_file():
        return DEFAULT_HAPP_DIR
    for env_var in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData"):
        base = os.environ.get(env_var)
        if not base:
            continue
        for candidate in (Path(base) / "FlyFrogLLC" / "Happ", Path(base) / "Happ"):
            if (candidate / "Happ.exe").is_file():
                return candidate
    return DEFAULT_HAPP_DIR


def _read_reg_str(root: int, subkey: str, name: str, default: str = "") -> str:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return str(val)
    except OSError:
        return default


def _query_qt_sysinfo(happ_dir: Path) -> dict[str, str]:
    qt_dll = happ_dir / "Qt6Core.dll"
    if not qt_dll.is_file():
        return {}
    try:
        os.add_dll_directory(str(happ_dir))
        qt = ctypes.CDLL(str(qt_dll))

        def call_qb(symbol: str) -> str:
            fn = getattr(qt, symbol)
            buf = (ctypes.c_uint64 * 4)()
            fn.argtypes = [ctypes.c_void_p]
            fn.restype = ctypes.c_void_p
            fn(ctypes.byref(buf))
            ptr, size = buf[1], buf[2]
            return ctypes.string_at(ptr, size).decode("utf-8", errors="replace") if ptr and 0 < size < 512 else ""

        def call_qs(symbol: str) -> str:
            fn = getattr(qt, symbol)
            buf = (ctypes.c_uint64 * 4)()
            fn.argtypes = [ctypes.c_void_p]
            fn.restype = ctypes.c_void_p
            fn(ctypes.byref(buf))
            ptr, size = buf[1], buf[2]
            return ctypes.string_at(ptr, size * 2).decode("utf-16le", errors="replace") if ptr and 0 < size < 512 else ""

        return {
            "machineUniqueId": call_qb("?machineUniqueId@QSysInfo@@SA?AVQByteArray@@XZ"),
            "productType": call_qs("?productType@QSysInfo@@SA?AVQString@@XZ"),
            "productVersion": call_qs("?productVersion@QSysInfo@@SA?AVQString@@XZ"),
            "machineHostName": call_qs("?machineHostName@QSysInfo@@SA?AVQString@@XZ"),
        }
    except Exception:
        return {}


def _get_file_version(exe_path: Path) -> str:
    if not exe_path.is_file():
        return ""
    try:
        version_dll = ctypes.windll.version
        path_str = str(exe_path)
        size = version_dll.GetFileVersionInfoSizeW(path_str, None)
        if not size:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(path_str, 0, size, buf):
            return ""
        lplp_buffer = ctypes.c_void_p()
        pu_len = ctypes.c_uint()
        if not version_dll.VerQueryValueW(buf, "\\", ctypes.byref(lplp_buffer), ctypes.byref(pu_len)):
            return ""

        class VS_FIXEDFILEINFO(ctypes.Structure):
            _fields_ = [
                ("dwSignature", ctypes.c_uint32),
                ("dwStrucVersion", ctypes.c_uint32),
                ("dwFileVersionMS", ctypes.c_uint32),
                ("dwFileVersionLS", ctypes.c_uint32),
            ]

        info = ctypes.cast(lplp_buffer, ctypes.POINTER(VS_FIXEDFILEINFO)).contents
        return (
            f"{info.dwFileVersionMS >> 16}.{info.dwFileVersionMS & 0xFFFF}."
            f"{info.dwFileVersionLS >> 16}.{info.dwFileVersionLS & 0xFFFF}"
        )
    except Exception:
        return ""


def _extract_ua_parts(exe_path: Path) -> tuple[str, str]:
    file_ver = _get_file_version(exe_path)
    short_ver = ".".join(file_ver.split(".")[:3]) if file_ver else "4.3.0"
    build_id = ""
    if exe_path.is_file():
        try:
            data = exe_path.read_bytes()
            marker = data.find(b"Happ/%1/%2/%3%4%5")
            if marker != -1:
                window = data[max(0, marker - 128) : marker + 128]
                ts_match = re.search(rb"\x00(\d{10})\x00", window)
                if ts_match:
                    ts = ts_match.group(1).decode("ascii")
                    m_sfx = re.search(rb"\x00(\d{2})\x00", window[ts_match.end() :])
                    suffix = m_sfx.group(1).decode("ascii") if m_sfx else ""
                    build_id = f"{ts}5{suffix}" if suffix else ts
        except Exception:
            pass
    return short_ver, build_id or "2609151455503"


@lru_cache(maxsize=1)
def get_happ_headers() -> dict[str, str]:
    """Возвращает полный набор HTTP-заголовков Happ для запросов подписки."""
    happ_dir = _find_happ_dir()
    exe_path = happ_dir / "Happ.exe"
    qt_info = _query_qt_sysinfo(happ_dir)

    send_hwid = _read_reg_str(winreg.HKEY_CURRENT_USER, REG_SUBS_PATH, "subsSendHWID", "true").lower() == "true"
    alt_hwid = _read_reg_str(winreg.HKEY_CURRENT_USER, REG_SUBS_PATH, "subsAlternativeHWID", "false").lower() == "true"
    custom_ua = _read_reg_str(winreg.HKEY_CURRENT_USER, REG_SUBS_PATH, "subsUserAgent", "")
    if custom_ua == "@Invalid()":
        custom_ua = ""

    raw_hwid = qt_info.get("machineUniqueId") or _read_reg_str(
        winreg.HKEY_LOCAL_MACHINE, REG_CRYPTO_PATH, "MachineGuid", ""
    )
    hwid = raw_hwid.replace("-", "") if alt_hwid else raw_hwid

    product_type = qt_info.get("productType", "windows")
    os_name = product_type[:1].upper() + product_type[1:] if product_type else "Windows"
    short_ver, build_id = _extract_ua_parts(exe_path)
    user_agent = custom_ua or f"Happ/{short_ver}/{os_name}/{build_id}"

    headers = {
        "User-Agent": user_agent,
        "X-Device-OS": os_name,
        "X-Ver-OS": qt_info.get("productVersion", "11"),
        "X-Device-model": qt_info.get("machineHostName", os.environ.get("COMPUTERNAME", "PC")),
        "X-Device-Locale": locale.getlocale()[0] or "ru_RU",
        "X-Bundle-ID": "su.happ.proxyutility",
    }
    if send_hwid and hwid:
        headers["X-HWID"] = hwid

    return headers
