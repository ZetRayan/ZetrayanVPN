"""
warp_remote/warp_remote.py
Пульт дистанционного управления WARP на VPS:
- 🔍 Найти новые WARP — сканирует подписку с Happ-заголовками, проверяет через Cloudflare + Google и выбирает 4 разных моста
- 🔄 Сменить WARP — переключает активный WARP-слот в 3x-ui (Xray) на VPS
- 🩺 Проверить — проверяет состояние текущих мостов и WARP
"""

from __future__ import annotations

import ctypes
import os
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from PIL import Image, ImageTk
import pystray

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
    BUNDLE_DIR = getattr(sys, "_MEIPASS", BASE_DIR)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    BUNDLE_DIR = BASE_DIR

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
if BUNDLE_DIR not in sys.path:
    sys.path.insert(0, BUNDLE_DIR)

DATA_DIR = os.path.join(BASE_DIR, "data")
ASSETS_DIR = os.path.join(BUNDLE_DIR, "app", "assets")

from app.tray_utils import ensure_icons, is_autostart_enabled, set_autostart
from warp_remote.vps_warp_client import (
    deploy_warp_ctl,
    format_country,
    load_vps_settings,
    run_warp_ctl,
    save_vps_settings,
)

BG = "#12151c"
PANEL = "#1a1f29"
CARD = "#222836"
ACCENT = "#3b82f6"
ACCENT2 = "#8b5cf6"
GREEN = "#10b981"
RED = "#ef4444"
FG = "#e5e7eb"
MUTED = "#9ca3af"


class WarpRemoteApp(tk.Tk):
    def __init__(self):
        if os.name == "nt":
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ZetrayanVPN.WarpRemote.1")
            except Exception:
                pass
        super().__init__()
        self.title("ZetrayanVPN — Пульт WARP (VPS)")
        self.geometry("780x600")
        self.minsize(700, 520)
        self.configure(bg=BG)

        os.makedirs(DATA_DIR, exist_ok=True)
        self.vps_settings_file = os.path.join(DATA_DIR, "vps_settings.json")
        self.vps_script_local = os.path.join(BUNDLE_DIR, "server", "warp_ctl.py")
        self.vps_cfg = load_vps_settings(self.vps_settings_file)
        self.vps_state: dict = {"active_slot": 1, "active_bridge_idx": 0, "bridges": [], "warps": []}
        self._vps_busy = False
        self._vps_queue: queue.Queue = queue.Queue()
        self._vps_synced = False
        threading.Thread(target=self._vps_worker_loop, daemon=True).start()

        self._icon_ico, self._icon_png = ensure_icons(ASSETS_DIR)
        try:
            self.iconbitmap(self._icon_ico)
        except Exception:
            pass
        try:
            self._icon_photo_large = tk.PhotoImage(file=self._icon_png)
            self.iconphoto(True, self._icon_photo_large)
            self._toolbar_logo = ImageTk.PhotoImage(Image.open(self._icon_png).resize((26, 26), Image.Resampling.LANCZOS))
        except Exception:
            self._icon_photo_large = None
            self._toolbar_logo = None

        self._tray_icon: pystray.Icon | None = None
        self._in_tray = False

        self._setup_styles()
        self._build_ui()
        self._init_tray()
        self._refresh_main_card()

        self.bind("<Unmap>", self._on_window_unmap)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        if self.vps_cfg.get("host") and self.vps_cfg.get("password"):
            self.after(350, self._refresh_status_async)

        if "--tray" in sys.argv:
            self.after(80, self._hide_to_tray)

    def _setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL, foreground=FG, fieldbackground=PANEL, rowheight=26, borderwidth=0, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background=CARD, foreground=FG, borderwidth=0, font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#2d3748")], foreground=[("selected", "#ffffff")])
        style.configure("Vertical.TScrollbar", background="#475569", troughcolor=PANEL, arrowcolor=FG, borderwidth=0, width=12)

    def _build_ui(self):
        top = tk.Frame(self, bg=PANEL, pady=8, padx=12)
        top.pack(fill=tk.X)
        if self._toolbar_logo is not None:
            tk.Label(top, image=self._toolbar_logo, bg=PANEL).pack(side=tk.LEFT, padx=(0, 6))
        tk.Label(top, text="WARP Пульт (VPS)", bg=PANEL, fg="#fbbf24", font=("Segoe UI", 12, "bold")).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(top, text="📥 В трей", command=self._hide_to_tray, bg="#334155", fg=FG, relief=tk.FLAT, padx=9, pady=4, font=("Segoe UI", 8, "bold"), cursor="hand2").pack(side=tk.RIGHT, padx=(6, 0))
        self.autostart_var = tk.BooleanVar(value=is_autostart_enabled("ZetrayanWarpRemote"))
        tk.Checkbutton(
            top, text="Автозапуск", variable=self.autostart_var,
            command=self._toggle_autostart, bg=PANEL, fg=FG, selectcolor=CARD,
            activebackground=PANEL, activeforeground=FG, font=("Segoe UI", 8, "bold"), cursor="hand2"
        ).pack(side=tk.RIGHT)

        main = tk.Frame(self, bg=BG, padx=14, pady=12)
        main.pack(fill=tk.BOTH, expand=True)

        hero = tk.Frame(main, bg=CARD, padx=16, pady=14, highlightbackground="#2d3748", highlightthickness=1)
        hero.pack(fill=tk.X, pady=(0, 10))

        self.find_btn = tk.Button(
            hero, text="🔍 Найти новые WARP", command=self._reconfigure_bridges_async,
            bg=ACCENT, fg="#ffffff", activebackground="#2563eb", activeforeground="#ffffff",
            relief=tk.FLAT, padx=18, pady=14, font=("Segoe UI", 10, "bold"), cursor="hand2"
        )
        self.find_btn.pack(side=tk.LEFT, padx=(0, 18))

        info = tk.Frame(hero, bg=CARD)
        info.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.status_title_lbl = tk.Label(info, text="Укажите IP, пароль VPS и URL подписки", bg=CARD, fg=MUTED, font=("Segoe UI", 11, "bold"), anchor="w")
        self.status_title_lbl.pack(fill=tk.X)

        self.warp_lbl = tk.Label(info, text="Активный WARP: —", bg=CARD, fg="#93c5fd", font=("Segoe UI", 9, "bold"), anchor="w", pady=2)
        self.warp_lbl.pack(fill=tk.X)

        self.bridge_lbl = tk.Label(info, text="Мост: —", bg=CARD, fg=MUTED, font=("Segoe UI", 9), anchor="w", pady=1)
        self.bridge_lbl.pack(fill=tk.X)

        vps_bar = tk.Frame(main, bg=PANEL, padx=10, pady=8)
        vps_bar.pack(fill=tk.X, pady=(0, 6))

        self.vps_host_var = tk.StringVar(value=self.vps_cfg.get("host", ""))
        self.vps_pass_var = tk.StringVar(value=self.vps_cfg.get("password", ""))
        self.vps_sub_var = tk.StringVar(value=self.vps_cfg.get("subscription_url", ""))

        row1 = tk.Frame(vps_bar, bg=PANEL)
        row1.pack(fill=tk.X, pady=(0, 6))
        tk.Label(row1, text="IP VPS:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT)
        tk.Entry(row1, textvariable=self.vps_host_var, width=16, bg="#0d1016", fg=FG, insertbackground=FG, relief=tk.FLAT, font=("Consolas", 9)).pack(side=tk.LEFT, padx=(4, 10))
        tk.Label(row1, text="Пароль:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT)
        tk.Entry(row1, textvariable=self.vps_pass_var, width=14, show="*", bg="#0d1016", fg=FG, insertbackground=FG, relief=tk.FLAT, font=("Consolas", 9)).pack(side=tk.LEFT, padx=(4, 8))
        tk.Button(row1, text="Сохранить", command=self._save_and_refresh, bg="#374151", fg=FG, relief=tk.FLAT, padx=9, pady=3, font=("Segoe UI", 8), cursor="hand2").pack(side=tk.LEFT)

        self.check_btn = tk.Button(row1, text="🩺 Проверить", command=self._check_bridges_async, bg="#0f766e", fg="#ccfbf1", relief=tk.FLAT, padx=10, pady=3, font=("Segoe UI", 8, "bold"), cursor="hand2")
        self.check_btn.pack(side=tk.RIGHT, padx=(6, 0))
        self.switch_btn = tk.Button(row1, text="🔄 Сменить WARP", command=self._switch_next_async, bg=ACCENT2, fg="#fff", relief=tk.FLAT, padx=10, pady=3, font=("Segoe UI", 8, "bold"), cursor="hand2")
        self.switch_btn.pack(side=tk.RIGHT)

        row2 = tk.Frame(vps_bar, bg=PANEL)
        row2.pack(fill=tk.X)
        tk.Label(row2, text="URL подписки (для мостов):", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT)
        tk.Entry(row2, textvariable=self.vps_sub_var, bg="#0d1016", fg=FG, insertbackground=FG, relief=tk.FLAT, font=("Consolas", 9)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(6, 0))

        tbl_wrap = tk.Frame(main, bg=PANEL, padx=6, pady=6)
        tbl_wrap.pack(fill=tk.BOTH, expand=True, pady=(0, 8))
        cols = ("slot", "country", "ipv4", "bridge", "status")
        self.warps_tree = ttk.Treeview(tbl_wrap, columns=cols, show="headings", height=5, selectmode="browse")
        sb = ttk.Scrollbar(tbl_wrap, orient=tk.VERTICAL, command=self.warps_tree.yview)
        self.warps_tree.configure(yscrollcommand=sb.set)
        for cid, title, w, anc in (
            ("slot", "WARP", 65, "center"),
            ("country", "Страна", 160, "w"),
            ("ipv4", "Выходной IPv4", 125, "center"),
            ("bridge", "Мост (сервер подписки)", 240, "w"),
            ("status", "Состояние", 90, "center"),
        ):
            self.warps_tree.heading(cid, text=title)
            self.warps_tree.column(cid, width=w, anchor=anc)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.warps_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.warps_tree.bind("<Double-1>", lambda _e: self._switch_next_async())

        log_frame = tk.Frame(self, bg=PANEL, padx=10, pady=6)
        log_frame.pack(fill=tk.X, side=tk.BOTTOM)
        tk.Label(log_frame, text="Журнал команд VPS (двойной клик по строке переключает WARP):", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(anchor="w")
        self.log_box = scrolledtext.ScrolledText(log_frame, height=6, bg="#0b0e14", fg="#cbd5e1", font=("Consolas", 8), borderwidth=0, state=tk.DISABLED)
        self.log_box.pack(fill=tk.X)

    def _log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        def _append():
            self.log_box.configure(state=tk.NORMAL)
            self.log_box.insert(tk.END, f"[{ts}] {msg}\n")
            self.log_box.see(tk.END)
            self.log_box.configure(state=tk.DISABLED)
        self.after(0, _append)

    def _save_creds(self):
        self.vps_cfg["host"] = self.vps_host_var.get().strip()
        self.vps_cfg["password"] = self.vps_pass_var.get()
        self.vps_cfg["subscription_url"] = self.vps_sub_var.get().strip()
        self._vps_synced = False
        save_vps_settings(self.vps_settings_file, self.vps_cfg)

    def _save_and_refresh(self):
        self._save_creds()
        if self.vps_cfg.get("host") and self.vps_cfg.get("password"):
            self._refresh_status_async()

    def _refresh_main_card(self):
        if self._vps_busy:
            self.status_title_lbl.configure(text="Выполняется команда на VPS...", fg="#fbbf24")
            self.find_btn.configure(state=tk.DISABLED, text="⏳ Поиск...")
            self.switch_btn.configure(state=tk.DISABLED)
            self.check_btn.configure(state=tk.DISABLED)
        elif self.vps_cfg.get("host") and self.vps_cfg.get("password"):
            self.status_title_lbl.configure(text="Готово — ручное управление VPS WARP", fg=GREEN)
            self.find_btn.configure(state=tk.NORMAL, text="🔍 Найти новые WARP")
            self.switch_btn.configure(state=tk.NORMAL)
            self.check_btn.configure(state=tk.NORMAL)
        else:
            self.status_title_lbl.configure(text="Укажите IP, пароль VPS и подписку ниже", fg=MUTED)
            self.find_btn.configure(state=tk.NORMAL, text="🔍 Найти новые WARP")
            self.switch_btn.configure(state=tk.NORMAL)
            self.check_btn.configure(state=tk.NORMAL)

        st_data = self.vps_state or {}
        act_slot = st_data.get("active_slot", 1)
        act_br = st_data.get("active_bridge_idx", 0)
        warps = st_data.get("warps") or []
        bridges = st_data.get("bridges") or []

        cur_w = next((w for w in warps if w["slot"] == act_slot), None)
        if cur_w:
            c_str = format_country(cur_w.get("cf_loc", ""), cur_w.get("google_country", ""))
            gl_low = (cur_w.get("google_country") or "").lower()
            is_ru_ir = ("russia" in gl_low or "iran" in gl_low or cur_w.get("strict_google_ok") is False)
            warn_s = "  ⚠ RU/IR! Смените WARP" if is_ru_ir else ""
            self.warp_lbl.configure(
                text=f"Активный WARP #{act_slot}: {c_str}  ({cur_w.get('ip_v4') or '?'}){warn_s}",
                fg="#fbbf24" if is_ru_ir else "#93c5fd",
            )
        else:
            self.warp_lbl.configure(text="Активный WARP: нажмите «Найти новые WARP» или «Проверить»", fg="#93c5fd")

        cur_b = next((b for b in bridges if b["idx"] == act_br), None)
        if cur_b:
            ok_b = cur_b.get("warp_ok")
            b_txt = f"Мост #{act_br}: ● OK — {cur_b.get('name', '')} ({cur_b.get('latency_ms', 0)} мс)" if ok_b else f"Мост #{act_br}: ✗ Сбой ({cur_b.get('error', '')})"
            self.bridge_lbl.configure(text=b_txt, fg=GREEN if ok_b else RED)
        else:
            self.bridge_lbl.configure(text="Мост: не загружен", fg=MUTED)

        for r in self.warps_tree.get_children():
            self.warps_tree.delete(r)
        for w in warps:
            sn = w["slot"]
            b_idx = int(w.get("bridge_idx", 0))
            br = next((b for b in bridges if b["idx"] == b_idx), None)
            mark = f"★ #{sn}" if sn == act_slot else f"#{sn}"
            c_str = format_country(w.get("cf_loc", ""), w.get("google_country", ""))
            b_name = br.get("name", "—") if br else "—"
            is_ok = bool(w.get("ok")) and (br is None or bool(br.get("warp_ok", True)))
            is_strict = (w.get("strict_google_ok") is not False) and not any(x in (w.get("google_country") or "").lower() for x in ("russia", "iran"))
            st_lbl = ("● OK" if is_strict else "⚠ RU/IR") if is_ok else "✗ Сбой"
            self.warps_tree.insert("", tk.END, iid=str(sn), values=(
                mark, c_str, w.get("ip_v4") or "—", b_name, st_lbl
            ))

    def _vps_worker_loop(self):
        while True:
            job = self._vps_queue.get()
            if job is None:
                break
            label, args = job
            self.after(0, self._set_busy_flag, True)
            try:
                if not self._vps_synced:
                    dep = deploy_warp_ctl(self.vps_cfg, self.vps_script_local)
                    if dep.get("ok"):
                        self._vps_synced = True
                res = run_warp_ctl(self.vps_cfg, args, timeout=150.0)
                if not res.get("ok") and "No such file" in str(res.get("error", "")):
                    deploy_warp_ctl(self.vps_cfg, self.vps_script_local)
                    self._vps_synced = True
                    res = run_warp_ctl(self.vps_cfg, args, timeout=150.0)
            except Exception as e:
                res = {"ok": False, "error": str(e)}

            def _done(r=res, lbl=label):
                self._vps_busy = not self._vps_queue.empty()
                if r.get("ok"):
                    if "state" in r:
                        self.vps_state = r["state"]
                    self._log(f"[+] {lbl}: OK" + (f" -> {r.get('warp_ip')} ({r.get('google_country') or r.get('cf_loc')})" if r.get("warp_ip") else ""))
                else:
                    self._log(f"[!] {lbl}: {r.get('error')}")
                self._refresh_main_card()

            self.after(0, _done)

    def _set_busy_flag(self, val: bool):
        self._vps_busy = val
        self._refresh_main_card()

    def _run_vps(self, label: str, args: list[str]):
        if self._vps_busy or not self._vps_queue.empty():
            return
        self._save_creds()
        if not self.vps_cfg.get("host") or not self.vps_cfg.get("password"):
            self._log("[!] Укажите IP и пароль VPS.")
            messagebox.showwarning("VPS", "Укажите IP адрес и пароль VPS и нажмите «Сохранить».", parent=self)
            return
        self._vps_busy = True
        self._refresh_main_card()
        self._log(f"[*] {label}...")
        self._vps_queue.put((label, args))

    def _refresh_status_async(self):
        self._run_vps("Статус VPS", ["status"])

    def _check_bridges_async(self):
        self._run_vps("Проверка текущих мостов", ["check-bridges"])

    def _switch_next_async(self):
        sel = self.warps_tree.selection()
        target = sel[0] if sel else "next"
        self._run_vps(f"Переключение на WARP #{target}", ["switch", str(target)])

    def _reconfigure_bridges_async(self):
        if not self.vps_sub_var.get().strip():
            messagebox.showwarning("Подписка", "Укажите URL подписки для поиска зарубежных мостов.", parent=self)
            return
        self._run_vps("Поиск новых рабочих серверов WARP", ["auto-reconfigure"])

    def _toggle_autostart(self):
        want = bool(self.autostart_var.get())
        ok, err = set_autostart(want, os.path.abspath(__file__), task_name="ZetrayanWarpRemote")
        if not ok:
            self.autostart_var.set(is_autostart_enabled("ZetrayanWarpRemote"))
            messagebox.showwarning("Автозапуск", f"Нужны права Администратора:\n{err}", parent=self)
            return
        self._log(f"[+] Автозапуск {'включён' if want else 'отключён'}.")

    def _init_tray(self):
        if self._tray_icon is not None:
            return
        try:
            tray_img = Image.open(self._icon_png).resize((64, 64), Image.Resampling.LANCZOS)
        except Exception:
            tray_img = Image.new("RGBA", (64, 64), (245, 158, 11, 255))
        menu = pystray.Menu(
            pystray.MenuItem("Открыть WARP Пульт", lambda _i, _m: self.after(0, self._show_from_tray), default=True),
            pystray.MenuItem("Найти новые WARP", lambda _i, _m: self.after(0, self._reconfigure_bridges_async)),
            pystray.MenuItem("Сменить WARP сейчас", lambda _i, _m: self.after(0, self._switch_next_async)),
            pystray.MenuItem("Выход", lambda _i, _m: self.after(0, self._on_close)),
        )
        self._tray_icon = pystray.Icon("ZetrayanWarpRemote", tray_img, "WARP Пульт (VPS)", menu)
        try:
            self._tray_icon.run_detached()
        except Exception:
            self._tray_icon = None

    def _on_window_unmap(self, event):
        if event.widget is self and not self._in_tray and self.state() == "iconic":
            self.after(10, self._hide_to_tray)

    def _hide_to_tray(self):
        if self._tray_icon is None:
            self._init_tray()
        if self._tray_icon is not None:
            self._in_tray = True
            self.withdraw()

    def _show_from_tray(self):
        self._in_tray = False
        self.deiconify()
        self.state("normal")
        self.lift()
        self.focus_force()

    def _on_close(self):
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None
        self.destroy()


if __name__ == "__main__":
    app = WarpRemoteApp()
    app.mainloop()
