import copy
import ctypes
import json
import os
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import urllib.parse
import psutil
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

from app.config_builder import (
    DEFAULT_ROUTING,
    LISTS_DIR,
    RULE_MODES,
    build_xray_config,
    classify_mixed_entry,
    expand_rule_pattern,
    has_blocking_rules,
    merge_routing_cfg,
    re_split_patterns,
    resolve_list_file_path,
)
from app.diagnostics import (
    check_external_ip,
    check_proxy_204,
    check_tcp_ping,
    check_tls_handshake,
)
from app.parser import fetch_subscription, parse_text_payload, parse_xray_json_item
from app.sysproxy import disable_system_proxy
from app.tray_utils import ensure_icons, is_autostart_enabled, render_power_circle, set_autostart

CORE_DIR = os.path.join(BASE_DIR, "core")
ASSETS_DIR = os.path.join(BUNDLE_DIR, "app", "assets")
XRAY_BIN = os.path.join(CORE_DIR, "xray-client.exe")
DATA_DIR = os.path.join(BASE_DIR, "data")
STATE_FILE = os.path.join(DATA_DIR, "state.json")
ROUTING_FILE = os.path.join(DATA_DIR, "routing.json")
ACTIVE_CFG_FILE = os.path.join(DATA_DIR, "active_config.json")

SOCKS_PORT = 20808
HTTP_PORT = 20809

BG = "#12151c"
PANEL = "#1a1f29"
CARD = "#222836"
ACCENT = "#3b82f6"
ACCENT2 = "#8b5cf6"
GREEN = "#10b981"
RED = "#ef4444"
FG = "#e5e7eb"
MUTED = "#9ca3af"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Перезапускает ZetrayanVPN с правами Администратора (UAC) для режима TUN."""
    try:
        extra = " --tray" if "--tray" in sys.argv else ""
        if getattr(sys, "frozen", False):
            params = f"--elevated{extra}"
        else:
            script_path = os.path.abspath(__file__)
            params = f'"{script_path}" --elevated{extra}'
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, BASE_DIR, 1
        )
        return int(rc) > 32
    except Exception:
        return False


class ZetrayanApp(tk.Tk):
    def __init__(self):
        if os.name == "nt":
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ZetrayanVPN.Client.1")
            except Exception:
                pass
        super().__init__()
        self.title("ZetrayanVPN — Лёгкий клиент с каскадом (2 ВПН)")
        self.geometry("1160x720")
        self.minsize(1040, 620)
        self.configure(bg=BG)

        self._icon_ico, self._icon_png = ensure_icons(ASSETS_DIR)
        try:
            self.iconbitmap(self._icon_ico)
        except Exception:
            pass
        try:
            self._icon_photo_large = tk.PhotoImage(file=self._icon_png)
            self.iconphoto(True, self._icon_photo_large)
            self._toolbar_logo = ImageTk.PhotoImage(Image.open(self._icon_png).resize((32, 32), Image.Resampling.LANCZOS))
        except Exception:
            self._icon_photo_large = None
            self._toolbar_logo = None

        os.makedirs(DATA_DIR, exist_ok=True)
        self.servers: list[dict] = []
        self.subscriptions: list[str] = []
        self.collapsed_groups: set[str] = set()
        self.routing_cfg: dict = copy.deepcopy(DEFAULT_ROUTING)
        self.slot1_id: str | None = None
        self.slot2_id: str | None = None
        self.fav_slot1_id: str | None = None
        self.fav_slot2_id: str | None = None
        self.xray_proc: subprocess.Popen | None = None
        self._tray_icon: pystray.Icon | None = None
        self._in_tray = False

        # Сбросим старый system_proxy, если оставался от прежних запусков
        try:
            disable_system_proxy()
        except Exception:
            pass

        self._load_data()
        self._setup_styles()
        self._setup_clipboard_bindings()
        self._build_ui()
        self._refresh_server_tree()
        self._refresh_rules_list()
        self._update_slot_cards()
        self._init_tray()

        self.bind("<Unmap>", self._on_window_unmap)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        if "--tray" in sys.argv:
            self.after(80, self._hide_to_tray)

    def _setup_clipboard_bindings(self):
        # Fix Ctrl+V/C/X/A/Z/Y on Windows when Russian keyboard layout is active
        def _on_ctrl_key(event):
            w = event.widget
            shift = bool(event.state & 0x0001)
            # Undo / Redo for Text widgets (works in both RU and EN)
            if event.keycode == 90 and isinstance(w, tk.Text):  # Z / Я
                try:
                    w.edit_redo() if shift else w.edit_undo()
                except tk.TclError:
                    pass
                return "break"
            if event.keycode == 89 and isinstance(w, tk.Text):  # Y / Н
                try:
                    w.edit_redo()
                except tk.TclError:
                    pass
                return "break"

            if event.keysym.lower() in ("v", "c", "x", "a"):
                return
            if event.keycode == 86:  # V / М
                w.event_generate("<<Paste>>")
                return "break"
            elif event.keycode == 67:  # C / С
                w.event_generate("<<Copy>>")
                return "break"
            elif event.keycode == 88:  # X / Ч
                w.event_generate("<<Cut>>")
                return "break"
            elif event.keycode == 65:  # A / Ф
                if isinstance(w, tk.Text):
                    w.tag_add("sel", "1.0", "end-1c")
                elif isinstance(w, tk.Entry):
                    w.selection_range(0, tk.END)
                return "break"

        self.bind_all("<Control-KeyPress>", _on_ctrl_key)

        # Right-click context menu for Text and Entry widgets
        menu = tk.Menu(self, tearoff=0, bg=CARD, fg=FG, activebackground=ACCENT, activeforeground="#fff")

        def _ctx_undo():
            w = self.focus_get()
            if isinstance(w, tk.Text):
                try: w.edit_undo()
                except tk.TclError: pass

        def _ctx_redo():
            w = self.focus_get()
            if isinstance(w, tk.Text):
                try: w.edit_redo()
                except tk.TclError: pass

        def _ctx_select_all():
            w = self.focus_get()
            if isinstance(w, tk.Text):
                w.tag_add("sel", "1.0", "end-1c")
            elif isinstance(w, tk.Entry):
                w.selection_range(0, tk.END)

        menu.add_command(label="Отменить (Ctrl+Z)", command=_ctx_undo)
        menu.add_command(label="Повторить (Ctrl+Y)", command=_ctx_redo)
        menu.add_separator()
        menu.add_command(label="Вырезать (Ctrl+X)", command=lambda: self.focus_get() and self.focus_get().event_generate("<<Cut>>"))
        menu.add_command(label="Копировать (Ctrl+C)", command=lambda: self.focus_get() and self.focus_get().event_generate("<<Copy>>"))
        menu.add_command(label="Вставить (Ctrl+V)", command=lambda: self.focus_get() and self.focus_get().event_generate("<<Paste>>"))
        menu.add_separator()
        menu.add_command(label="Выделить всё (Ctrl+A)", command=_ctx_select_all)

        def _show_ctx(event):
            event.widget.focus_set()
            menu.tk_popup(event.x_root, event.y_root)

        self.bind_class("Text", "<Button-3>", _show_ctx)
        self.bind_class("Entry", "<Button-3>", _show_ctx)

    def _setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL, foreground=FG, fieldbackground=PANEL, rowheight=28, borderwidth=0, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background=CARD, foreground=FG, borderwidth=0, font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#2d3748")], foreground=[("selected", "#ffffff")])
        style.configure("TNotebook", background=PANEL, borderwidth=0)
        style.configure("TNotebook.Tab", background=CARD, foreground=MUTED, padding=(12, 6), font=("Segoe UI", 9, "bold"))
        style.map("TNotebook.Tab", background=[("selected", ACCENT)], foreground=[("selected", "#ffffff")])
        style.configure("Vertical.TScrollbar", background="#475569", troughcolor=PANEL, arrowcolor=FG, borderwidth=0, width=13)
        style.map("Vertical.TScrollbar", background=[("active", "#64748b")])

    def _load_data(self):
        if os.path.exists(ROUTING_FILE):
            try:
                with open(ROUTING_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                self.routing_cfg = merge_routing_cfg(loaded)
            except Exception:
                pass
        if os.path.exists(STATE_FILE):
            try:
                with open(STATE_FILE, "r", encoding="utf-8") as f:
                    st = json.load(f)
                self.servers = self._upgrade_cached_servers(st.get("servers", []))
                self.subscriptions = st.get("subscriptions", [])
                self.fav_slot1_id = st.get("fav_slot1_id")
                self.fav_slot2_id = st.get("fav_slot2_id")
            except Exception:
                pass
        else:
            self.subscriptions = []

    @staticmethod
    def _upgrade_cached_servers(servers: list[dict]) -> list[dict]:
        """Перепарсивает сохранённые Xray JSON-профили, чтобы исправить LTE fallback и пулы АВТОВЫБОР."""
        upgraded = []
        for s in servers:
            raw = s.get("raw") or ""
            if isinstance(raw, str) and raw.startswith("{") and ("proxy-fallback-1" in raw or "balancers" in raw):
                try:
                    rec = parse_xray_json_item(json.loads(raw), source=s.get("source", "manual"))
                    if rec:
                        rec["id"] = s.get("id", rec["id"])
                        rec["ping_text"] = s.get("ping_text", "—")
                        upgraded.append(rec)
                        continue
                except Exception:
                    pass
            upgraded.append(s)
        return upgraded

    def _save_data(self):
        with open(ROUTING_FILE, "w", encoding="utf-8") as f:
            json.dump(self.routing_cfg, f, ensure_ascii=False, indent=2)
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "servers": self.servers,
                "subscriptions": self.subscriptions,
                "fav_slot1_id": self.fav_slot1_id,
                "fav_slot2_id": self.fav_slot2_id,
                "tunnel_mode": "tun",
            }, f, ensure_ascii=False, indent=2)

    def _build_ui(self):
        # Top toolbar
        top = tk.Frame(self, bg=PANEL, pady=8, padx=12)
        top.pack(fill=tk.X)

        if self._toolbar_logo is not None:
            tk.Label(top, image=self._toolbar_logo, bg=PANEL).pack(side=tk.LEFT, padx=(0, 6))
        tk.Label(top, text="ZetrayanVPN", bg=PANEL, fg="#60a5fa", font=("Segoe UI", 13, "bold")).pack(side=tk.LEFT, padx=(0, 10))

        if is_admin():
            tk.Label(top, text="🛡 TUN (Весь ПК)", bg="#064e3b", fg=GREEN, padx=8, pady=3, font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(0, 12))
        else:
            tk.Button(
                top, text="⚠ Включить Admin (нужен для TUN)",
                command=lambda: relaunch_as_admin() and (self._save_data(), self.destroy()),
                bg="#78350f", fg="#fde68a", relief=tk.FLAT, padx=8, pady=3, font=("Segoe UI", 8, "bold"), cursor="hand2"
            ).pack(side=tk.LEFT, padx=(0, 12))

        def mk_btn(parent, text, cmd, bg=CARD):
            return tk.Button(parent, text=text, command=cmd, bg=bg, fg=FG, relief=tk.FLAT, padx=11, pady=5, cursor="hand2", font=("Segoe UI", 9, "bold" if bg != CARD else "normal"))

        mk_btn(top, "+ Подписка / Ключ", self._open_add_dialog, bg=ACCENT).pack(side=tk.LEFT, padx=(0, 6))
        mk_btn(top, "Обновить подписки", self._update_all_subs).pack(side=tk.LEFT, padx=(0, 6))
        mk_btn(top, "Открыть JSON", self._open_json_dialog).pack(side=tk.LEFT, padx=(0, 6))
        mk_btn(top, "Проверить пинг", self._ping_selected_or_all).pack(side=tk.LEFT)

        mk_btn(top, "📥 В трей", self._hide_to_tray, bg="#334155").pack(side=tk.RIGHT, padx=(6, 0))
        self.autostart_var = tk.BooleanVar(value=is_autostart_enabled())
        tk.Checkbutton(
            top, text="Автозапуск", variable=self.autostart_var,
            command=self._toggle_autostart, bg=PANEL, fg=FG, selectcolor=CARD,
            activebackground=PANEL, activeforeground=FG, font=("Segoe UI", 9, "bold"), cursor="hand2"
        ).pack(side=tk.RIGHT, padx=(0, 6))

        # Status bar
        status_bar = tk.Frame(self, bg="#0d1016", pady=6, padx=12)
        status_bar.pack(fill=tk.X)
        self.status_lbl = tk.Label(status_bar, text="Статус: Отключено", bg="#0d1016", fg=MUTED, font=("Segoe UI", 10, "bold"))
        self.status_lbl.pack(side=tk.LEFT)
        self.ip_lbl = tk.Label(status_bar, text="Внешний IP: не проверялся", bg="#0d1016", fg=MUTED, font=("Segoe UI", 9))
        self.ip_lbl.pack(side=tk.RIGHT, padx=(8, 0))
        tk.Button(status_bar, text="Проверить IP", command=self._check_ip_async, bg=CARD, fg=FG, relief=tk.FLAT, padx=8, pady=2, font=("Segoe UI", 8)).pack(side=tk.RIGHT)

        # Main area: Left (Notebook: Servers | Huge Route List) + Right (2 VPN slot buttons)
        main_frame = tk.Frame(self, bg=BG, padx=12, pady=10)
        main_frame.pack(fill=tk.BOTH, expand=True)

        self.left_nb = ttk.Notebook(main_frame)
        self.left_nb.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))

        # --- Left Tab 1: Servers ---
        left = tk.Frame(self.left_nb, bg=PANEL, padx=8, pady=8)
        self.left_nb.add(left, text="🌐 Серверы (по подпискам)")

        lh = tk.Frame(left, bg=PANEL)
        lh.pack(fill=tk.X, pady=(0, 6))
        tk.Label(lh, text="Список серверов (по группам / подпискам)", bg=PANEL, fg=FG, font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT)
        tk.Button(lh, text="Удалить выбранный", command=self._delete_selected, bg="#374151", fg=FG, relief=tk.FLAT, padx=8, pady=2, font=("Segoe UI", 8)).pack(side=tk.RIGHT)
        tk.Button(lh, text="Свернуть / Развернуть", command=self._toggle_all_groups, bg="#374151", fg=FG, relief=tk.FLAT, padx=8, pady=2, font=("Segoe UI", 8)).pack(side=tk.RIGHT, padx=(0, 6))

        tree_wrap = tk.Frame(left, bg=PANEL)
        tree_wrap.pack(fill=tk.BOTH, expand=True)

        cols = ("slot", "name", "proto", "addr", "ping")
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="tree headings", selectmode="browse")
        tree_sb = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_sb.set)
        self.tree.heading("#0", text="")
        self.tree.column("#0", width=28, minwidth=24, stretch=False)
        self.tree.heading("slot", text="Слот")
        self.tree.heading("name", text="Название")
        self.tree.heading("proto", text="Протокол")
        self.tree.heading("addr", text="Адрес")
        self.tree.heading("ping", text="Пинг / TLS")
        self.tree.column("slot", width=65, anchor="center")
        self.tree.column("name", width=200)
        self.tree.column("proto", width=105, anchor="center")
        self.tree.column("addr", width=170)
        self.tree.column("ping", width=130, anchor="center")
        self.tree.tag_configure("group", background="#1e293b", foreground="#93c5fd", font=("Segoe UI", 9, "bold"))
        tree_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # --- Left Tab 2: ONE HUGE RULE LIST ---
        self.tab_rules = tk.Frame(self.left_nb, bg=PANEL, padx=8, pady=8)
        self.left_nb.add(self.tab_rules, text="🛡 Спец. маршруты (Белые / Чёрные списки)")
        self._build_rules_tab(self.tab_rules)

        # Right column: Two Circular VPN Power Controls!
        right = tk.Frame(main_frame, bg=BG, width=340)
        right.pack(side=tk.RIGHT, fill=tk.Y)
        right.pack_propagate(False)

        self._circle_imgs: dict[tuple[int, str, bool], ImageTk.PhotoImage] = {}
        self._circle_state: dict[int, str] = {1: "off", 2: "off"}
        self._circle_hover: dict[int, bool] = {1: False, 2: False}
        for snum, rgb in ((1, (59, 130, 246)), (2, (139, 92, 246))):
            for st in ("off", "ready", "busy", "on"):
                for hv in (False, True):
                    self._circle_imgs[(snum, st, hv)] = ImageTk.PhotoImage(
                        render_power_circle(84, st, rgb, hover=hv)
                    )

        def _build_slot_card(slot_num: int, title: str, title_fg: str):
            card = tk.Frame(right, bg=CARD, padx=12, pady=10, highlightbackground="#2d3748", highlightthickness=1)
            card.pack(fill=tk.X, pady=(0, 6))

            body = tk.Frame(card, bg=CARD)
            body.pack(fill=tk.X)

            circle = tk.Label(body, image=self._circle_imgs[(slot_num, "off", False)], bg=CARD, cursor="hand2", bd=0)
            circle.pack(side=tk.LEFT, padx=(0, 12))
            circle.bind("<Button-1>", lambda _e: self._on_circle_click(slot_num))
            circle.bind("<Enter>", lambda _e: self._set_circle_hover(slot_num, True))
            circle.bind("<Leave>", lambda _e: self._set_circle_hover(slot_num, False))

            info = tk.Frame(body, bg=CARD)
            info.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

            hdr = tk.Frame(info, bg=CARD)
            hdr.pack(fill=tk.X)
            tk.Label(hdr, text=title, bg=CARD, fg=title_fg, font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT)
            badge = tk.Label(hdr, text="○ Выкл", bg="#1e293b", fg=MUTED, padx=6, pady=1, font=("Segoe UI", 7, "bold"))
            badge.pack(side=tk.RIGHT)

            lbl = tk.Label(info, text="Не выбран", bg=CARD, fg=MUTED, wraplength=200, justify="left", anchor="w", font=("Segoe UI", 9), pady=4)
            lbl.pack(fill=tk.X)

            acts = tk.Frame(info, bg=CARD)
            acts.pack(fill=tk.X, pady=(2, 0))
            btn_pick = tk.Button(
                acts, text="Назначить из списка", command=lambda: self._assign_slot(slot_num),
                bg="#2d3748", fg=FG, relief=tk.FLAT, pady=4, padx=8, font=("Segoe UI", 8, "bold"), cursor="hand2"
            )
            btn_pick.pack(side=tk.LEFT, fill=tk.X, expand=True)
            btn_unpin = tk.Button(
                acts, text="✕", command=lambda: self._unpin_favorite(slot_num),
                bg="#374151", fg=MUTED, relief=tk.FLAT, pady=4, padx=7, font=("Segoe UI", 8), cursor="hand2"
            )
            return circle, badge, lbl, btn_pick, btn_unpin

        self.circle1, self.badge1, self.slot1_lbl, self.btn_vpn1, self.btn_unpin1 = _build_slot_card(
            1, "1. ВПН 1 · Вход", "#60a5fa"
        )

        # Compact Cascade / Priority strip
        mode_box = tk.Frame(right, bg=PANEL, padx=10, pady=7, highlightbackground="#252c3d", highlightthickness=1)
        mode_box.pack(fill=tk.X, pady=(0, 6))

        top_mode = tk.Frame(mode_box, bg=PANEL)
        top_mode.pack(fill=tk.X)
        self.cascade_var = tk.BooleanVar(value=bool(self.routing_cfg.get("cascade", True)))
        tk.Checkbutton(
            top_mode, text="Каскад (1 → 2)", variable=self.cascade_var,
            command=self._on_routing_mode_change, bg=PANEL, fg=FG, selectcolor=CARD,
            activebackground=PANEL, activeforeground=FG, font=("Segoe UI", 8, "bold"), cursor="hand2"
        ).pack(side=tk.LEFT)
        self.chain_lbl = tk.Label(top_mode, text="Одиночный / каскад", bg=PANEL, fg=MUTED, font=("Segoe UI", 8, "bold"))
        self.chain_lbl.pack(side=tk.RIGHT)

        self.default_vpn_var = tk.StringVar(value=self.routing_cfg.get("defaultVpn", "vpn-2"))
        prio_row = tk.Frame(mode_box, bg=PANEL)
        prio_row.pack(fill=tk.X, pady=(3, 0))
        tk.Label(prio_row, text="Весь трафик:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(0, 4))
        for val, txt in (("vpn-1", "ВПН 1"), ("vpn-2", "ВПН 2")):
            tk.Radiobutton(
                prio_row, text=txt, value=val, variable=self.default_vpn_var,
                command=self._on_routing_mode_change, bg=PANEL, fg=FG, selectcolor=CARD,
                activebackground=PANEL, activeforeground=FG, font=("Segoe UI", 8, "bold"), cursor="hand2"
            ).pack(side=tk.LEFT, padx=(0, 4))

        self.default_hint_lbl = tk.Label(
            mode_box, text="Дефолт: ВПН 2 → ВПН 1 → Без ВПН",
            bg=PANEL, fg=MUTED, font=("Segoe UI", 7)
        )
        self.default_hint_lbl.pack(anchor="w", pady=(2, 0))

        self.circle2, self.badge2, self.slot2_lbl, self.btn_vpn2, self.btn_unpin2 = _build_slot_card(
            2, "2. ВПН 2 · Выход", "#a78bfa"
        )

        # Disconnect all button
        tk.Button(
            right, text="⏹  Отключить всё", command=self._disconnect_all,
            bg="#7f1d1d", fg="#fecaca", relief=tk.FLAT, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2"
        ).pack(fill=tk.X, pady=(2, 0))

        # Bottom Log
        log_frame = tk.Frame(self, bg=PANEL, padx=10, pady=6)
        log_frame.pack(fill=tk.X, side=tk.BOTTOM)
        tk.Label(log_frame, text="Журнал ядра и проверок:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(anchor="w")
        self.log_box = scrolledtext.ScrolledText(log_frame, height=6, bg="#0b0e14", fg="#cbd5e1", font=("Consolas", 8), borderwidth=0, state=tk.DISABLED)
        self.log_box.pack(fill=tk.X)

        if not self.servers and self.subscriptions:
            self._log("Добавлены сохранённые подписки. Нажмите 'Обновить подписки'.")
        elif not self.servers:
            self._log("Нажмите '+ Подписка / Ключ', чтобы добавить подписку или конфигурацию.")

    def _log(self, msg: str):
        def _append():
            self.log_box.configure(state=tk.NORMAL)
            self.log_box.insert(tk.END, msg + "\n")
            self.log_box.see(tk.END)
            self.log_box.configure(state=tk.DISABLED)
        self.after(0, _append)

    def _get_server_by_id(self, sid: str | None) -> dict | None:
        if not sid:
            return None
        for s in self.servers:
            if s["id"] == sid:
                return s
        return None

    def _get_selected_server(self) -> dict | None:
        sel = self.tree.selection()
        if not sel:
            return None
        return self._get_server_by_id(sel[0])

    @staticmethod
    def _group_label(source: str) -> str:
        if not source or source == "manual":
            return "Вручную добавленные"
        parsed = urllib.parse.urlparse(source)
        return parsed.netloc or source

    def _sync_collapsed_groups(self):
        for iid in self.tree.get_children():
            if iid.startswith("grp:"):
                src = iid[4:]
                if self.tree.item(iid, "open"):
                    self.collapsed_groups.discard(src)
                else:
                    self.collapsed_groups.add(src)

    def _toggle_all_groups(self):
        groups = [iid for iid in self.tree.get_children() if iid.startswith("grp:")]
        if not groups:
            return
        any_open = any(self.tree.item(gid, "open") for gid in groups)
        new_open = not any_open
        for gid in groups:
            self.tree.item(gid, open=new_open)
            src = gid[4:]
            if new_open:
                self.collapsed_groups.discard(src)
            else:
                self.collapsed_groups.add(src)

    def _refresh_server_tree(self):
        prev_sel = self.tree.selection()
        prev_id = prev_sel[0] if prev_sel else None
        self._sync_collapsed_groups()
        for row in self.tree.get_children():
            self.tree.delete(row)

        grouped: dict[str, list[dict]] = {}
        for s in self.servers:
            src = s.get("source") or "manual"
            grouped.setdefault(src, []).append(s)

        for src, items in grouped.items():
            gid = f"grp:{src}"
            is_open = src not in self.collapsed_groups
            label = f"📁 {self._group_label(src)} ({len(items)})"
            self.tree.insert("", tk.END, iid=gid, open=is_open, tags=("group",), values=("", label, "", "", ""))
            for s in items:
                slot_mark = ""
                if s["id"] == self.slot1_id:
                    slot_mark = "ВПН 1"
                elif s["id"] == self.slot2_id:
                    slot_mark = "ВПН 2"
                self.tree.insert(gid, tk.END, iid=s["id"], values=(
                    slot_mark, s["name"], s["protocol"], f"{s['address']}:{s['port']}", s.get("ping_text", "—")
                ))
        if prev_id and self.tree.exists(prev_id):
            self.tree.selection_set(prev_id)

    def _set_circle_visual(self, slot_num: int, state: str):
        self._circle_state[slot_num] = state
        lbl = self.circle1 if slot_num == 1 else self.circle2
        hv = self._circle_hover.get(slot_num, False)
        lbl.configure(image=self._circle_imgs[(slot_num, state, hv)])

    def _set_circle_hover(self, slot_num: int, hover: bool):
        self._circle_hover[slot_num] = hover
        st = self._circle_state.get(slot_num, "off")
        lbl = self.circle1 if slot_num == 1 else self.circle2
        lbl.configure(image=self._circle_imgs[(slot_num, st, hover)])

    def _on_circle_click(self, slot_num: int):
        st = self._circle_state.get(slot_num, "off")
        if st == "busy":
            return
        active_id = self.slot1_id if slot_num == 1 else self.slot2_id
        if active_id:
            self._clear_slot(slot_num)
            return
        fav_id = self.fav_slot1_id if slot_num == 1 else self.fav_slot2_id
        fav_srv = self._get_server_by_id(fav_id)
        if fav_srv:
            self._assign_slot(slot_num, srv_override=fav_srv)
            return
        sel = self._get_selected_server()
        if sel:
            self._assign_slot(slot_num, srv_override=sel)
            return
        messagebox.showinfo("Выбор сервера", f"Кликните на сервер в списке слева, чтобы подключить ВПН {slot_num}.", parent=self)

    def _update_slot_cards(self):
        s1 = self._get_server_by_id(self.slot1_id)
        s2 = self._get_server_by_id(self.slot2_id)
        fav1 = self._get_server_by_id(self.fav_slot1_id)
        fav2 = self._get_server_by_id(self.fav_slot2_id)

        for slot_num, active, fav, badge, lbl, btn_unpin in (
            (1, s1, fav1, self.badge1, self.slot1_lbl, self.btn_unpin1),
            (2, s2, fav2, self.badge2, self.slot2_lbl, self.btn_unpin2),
        ):
            if active:
                self._set_circle_visual(slot_num, "on")
                badge.configure(text="● Включён", bg="#064e3b", fg=GREEN)
                lbl.configure(text=f"{active['name']}\n{active['address']}:{active['port']}", fg=FG)
                if btn_unpin.winfo_ismapped():
                    btn_unpin.pack_forget()
            elif fav:
                self._set_circle_visual(slot_num, "ready")
                badge.configure(text="★ Сохранён", bg="#1e3a5f" if slot_num == 1 else "#2e1f5e",
                                fg="#93c5fd" if slot_num == 1 else "#c4b5fd")
                lbl.configure(text=f"{fav['name']}\n{fav['address']}:{fav['port']}", fg="#cbd5e1")
                if not btn_unpin.winfo_ismapped():
                    btn_unpin.pack(side=tk.RIGHT, padx=(4, 0))
            else:
                self._set_circle_visual(slot_num, "off")
                badge.configure(text="○ Выкл", bg="#1e293b", fg=MUTED)
                lbl.configure(text="Выберите сервер слева", fg=MUTED)
                if btn_unpin.winfo_ismapped():
                    btn_unpin.pack_forget()

        def_vpn = self.routing_cfg.get("defaultVpn", "vpn-2")
        if hasattr(self, "default_hint_lbl"):
            if def_vpn == "vpn-1":
                self.default_hint_lbl.configure(text="Дефолт: ВПН 1 → ВПН 2 → Без ВПН")
            else:
                self.default_hint_lbl.configure(text="Дефолт: ВПН 2 → ВПН 1 → Без ВПН")

        if s1 and s2:
            if not self.routing_cfg.get("cascade", True):
                order = "1 > 2" if def_vpn == "vpn-1" else "2 > 1"
                self.chain_lbl.configure(text=f"⚡ Раздельно ({order})", fg="#fbbf24")
            elif def_vpn == "vpn-1":
                self.chain_lbl.configure(text="Каскад (осн: ВПН 1)", fg=GREEN)
            else:
                self.chain_lbl.configure(text="Каскад (1 → 2)", fg=GREEN)
        elif s1 or s2:
            self.chain_lbl.configure(text="Одиночный режим", fg="#60a5fa")
        elif self.routing_cfg.get("killSwitch") and has_blocking_rules(self.routing_cfg):
            self.chain_lbl.configure(text="🔒 Kill-Switch", fg="#f87171")
        else:
            self.chain_lbl.configure(text="Отключено", fg=MUTED)

    def _probe_chain(self, s1: dict | None, s2: dict | None, cascade: bool, default_vpn: str = "vpn-2", timeout: float = 6.0) -> tuple[bool, str]:
        """Проверяет цепочку (s1, s2) через временный local_only Xray перед переключением TUN."""
        if not s1 and not s2:
            return True, "ok"
        if not os.path.exists(XRAY_BIN):
            return False, f"Не найден {XRAY_BIN}"
        import socket, tempfile, time, urllib.request
        with socket.socket() as sk:
            sk.bind(("127.0.0.1", 0))
            sp = sk.getsockname()[1]
        with socket.socket() as sk:
            sk.bind(("127.0.0.1", 0))
            hp = sk.getsockname()[1]

        cfg = build_xray_config(
            s1, s2, {"cascade": cascade, "defaultVpn": default_vpn, "rules": []},
            tunnel_mode="local_only", socks_port=sp, http_port=hp,
        )
        fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="zetrayan_probe_")
        os.close(fd)
        proc = None
        try:
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False)
            env = os.environ.copy()
            env["XRAY_LOCATION_ASSET"] = CORE_DIR
            creationflags = 0x08000000 if os.name == "nt" else 0
            proc = subprocess.Popen(
                [XRAY_BIN, "run", "-c", cfg_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=env, creationflags=creationflags,
            )
            time.sleep(1.2)
            if proc.poll() is not None:
                return False, f"Xray завершился с кодом {proc.returncode}"
            proxy = urllib.request.ProxyHandler({
                "http": f"http://127.0.0.1:{hp}",
                "https": f"http://127.0.0.1:{hp}",
            })
            opener = urllib.request.build_opener(proxy)
            req = urllib.request.Request("https://www.gstatic.com/generate_204", headers={"User-Agent": "Mozilla/5.0"})
            with opener.open(req, timeout=timeout) as resp:
                if resp.status in (200, 204):
                    return True, "ok"
                return False, f"HTTP {resp.status}"
        except Exception as e:
            return False, str(e)
        finally:
            if proc:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            try:
                os.unlink(cfg_path)
            except Exception:
                pass

    def _activate_favorite(self, slot_num: int):
        fid = self.fav_slot1_id if slot_num == 1 else self.fav_slot2_id
        srv = self._get_server_by_id(fid)
        if not srv:
            messagebox.showinfo("Избранный ВПН", f"Сохранённый сервер для ВПН {slot_num} не найден.", parent=self)
            return
        self._assign_slot(slot_num, srv_override=srv)

    def _unpin_favorite(self, slot_num: int):
        if slot_num == 1:
            self.fav_slot1_id = None
        else:
            self.fav_slot2_id = None
        self._save_data()
        self._update_slot_cards()

    def _assign_slot(self, slot_num: int, srv_override: dict | None = None):
        srv = srv_override or self._get_selected_server()
        if not srv:
            messagebox.showinfo("Выбор сервера", "Сначала кликните на сервер в списке слева!")
            return

        prev_s1, prev_s2 = self.slot1_id, self.slot2_id
        sid = srv["id"]
        if slot_num == 1:
            if self.slot2_id == sid:
                self.slot2_id = None  # Переход из 2-й кнопки в 1-ю
            self.slot1_id = sid
        else:
            if self.slot1_id == sid:
                self.slot1_id = None  # Переход из 1-й кнопки во 2-ю
            self.slot2_id = sid

        cand_s1 = self._get_server_by_id(self.slot1_id)
        cand_s2 = self._get_server_by_id(self.slot2_id)
        cascade = bool(self.cascade_var.get()) if hasattr(self, "cascade_var") else bool(self.routing_cfg.get("cascade", True))
        def_vpn = self.default_vpn_var.get() if hasattr(self, "default_vpn_var") else self.routing_cfg.get("defaultVpn", "vpn-2")

        self.btn_vpn1.configure(state=tk.DISABLED)
        self.btn_vpn2.configure(state=tk.DISABLED)
        self._set_circle_visual(slot_num, "busy")
        self.status_lbl.configure(text=f"Проверка узла [{srv['name']}] перед подключением...", fg="#fbbf24")
        self._log(f"[*] Проверка узла [{srv['name']}] перед переключением TUN...")

        def _worker():
            ok, err = self._probe_chain(cand_s1, cand_s2, cascade, default_vpn=def_vpn)
            def _finish():
                self.btn_vpn1.configure(state=tk.NORMAL)
                self.btn_vpn2.configure(state=tk.NORMAL)
                if ok:
                    if slot_num == 1:
                        self.fav_slot1_id = sid
                    else:
                        self.fav_slot2_id = sid
                    self._log(f"[+] Узел [{srv['name']}] отвечает, включаем TUN.")
                    self._refresh_server_tree()
                    self._update_slot_cards()
                    self._apply_connection()
                else:
                    self.slot1_id, self.slot2_id = prev_s1, prev_s2
                    self._refresh_server_tree()
                    self._update_slot_cards()
                    self.status_lbl.configure(text=f"Ошибка: [{srv['name']}] не отвечает ({err})", fg=RED)
                    self._log(f"[!] Отмена: [{srv['name']}] не отвечает ({err}). Предыдущее состояние сохранено, чтобы не уронить интернет.")
                    messagebox.showwarning(
                        "Сервер не отвечает",
                        f"Узел «{srv['name']}» не прошёл проверку соединения:\n{err}\n\nПодключение отменено, чтобы не уронить интернет. Выберите другой узел.",
                        parent=self,
                    )
            self.after(0, _finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _clear_slot(self, slot_num: int):
        if slot_num == 1:
            self.slot1_id = None
        else:
            self.slot2_id = None
        self._refresh_server_tree()
        self._update_slot_cards()
        self._apply_connection()

    def _disconnect_all(self):
        self.slot1_id = None
        self.slot2_id = None
        self._refresh_server_tree()
        self._update_slot_cards()
        self._stop_xray()
        self.status_lbl.configure(text="Статус: Отключено", fg=MUTED)
        self._log("[*] Все подключения остановлены.")

    def _stop_xray(self):
        if self.xray_proc:
            try:
                self.xray_proc.terminate()
                self.xray_proc.wait(timeout=2)
            except Exception:
                try:
                    self.xray_proc.kill()
                except Exception:
                    pass
            self.xray_proc = None

    def _apply_connection(self):
        self._stop_xray()
        s1 = self._get_server_by_id(self.slot1_id)
        s2 = self._get_server_by_id(self.slot2_id)

        self.routing_cfg["cascade"] = bool(self.cascade_var.get())
        if hasattr(self, "default_vpn_var"):
            self.routing_cfg["defaultVpn"] = self.default_vpn_var.get()
        if hasattr(self, "rdns_var"):
            self.routing_cfg["remoteDns"] = self.rdns_var.get().strip() or "8.8.8.8"
            self.routing_cfg["directDns"] = self.ddns_var.get().strip()
        self._save_data()

        ks_only = (not s1 and not s2) and bool(self.routing_cfg.get("killSwitch")) and has_blocking_rules(self.routing_cfg)
        if not s1 and not s2 and not ks_only:
            self.status_lbl.configure(text="Статус: Отключено", fg=MUTED)
            return

        if not is_admin():
            if messagebox.askyesno(
                "Требуются права Администратора",
                "Для полного перехвата трафика ПК (TUN) нужны права Администратора.\n\nПерезапустить ZetrayanVPN от имени Администратора?",
            ):
                if relaunch_as_admin():
                    self._save_data()
                    self.destroy()
                    return
            self._log("[!] Подключение отменено: для режима TUN нужны права Администратора.")
            return

        try:
            cfg = build_xray_config(
                s1, s2, self.routing_cfg,
                tunnel_mode="tun", socks_port=SOCKS_PORT, http_port=HTTP_PORT,
                allow_killswitch_only=ks_only,
            )
        except Exception as e:
            messagebox.showerror("Ошибка конфига", str(e))
            return

        with open(ACTIVE_CFG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)

        if not os.path.exists(XRAY_BIN):
            messagebox.showerror("Ошибка", f"Не найден бинарник {XRAY_BIN}")
            return

        env = os.environ.copy()
        env["XRAY_LOCATION_ASSET"] = CORE_DIR
        creationflags = 0x08000000 if os.name == "nt" else 0
        try:
            with open(os.path.join(DATA_DIR, "xray.log"), "w", encoding="utf-8") as lf:
                lf.write("")
        except Exception:
            pass
        self.xray_proc = subprocess.Popen(
            [XRAY_BIN, "run", "-c", ACTIVE_CFG_FILE],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, creationflags=creationflags
        )
        threading.Thread(target=self._read_xray_output, args=(self.xray_proc,), daemon=True).start()
        self.after(900, lambda p=self.xray_proc: self._check_xray_alive(p))

        if ks_only:
            txt = "🔒 KILL-SWITCH (TUN): ВПН отключены, правила «Только ...» и Блок ЗАБЛОКИРОВАНЫ"
            self.status_lbl.configure(text=txt, fg="#f87171")
        elif s1 and s2:
            def_vpn = self.routing_cfg.get("defaultVpn", "vpn-2")
            def_name = "ВПН 1" if def_vpn == "vpn-1" else "ВПН 2"
            if not self.routing_cfg["cascade"]:
                txt = f"Подключено (TUN РАЗДЕЛЬНО, дефолт {def_name}): ВПН1=[{s1['name']}] || ВПН2=[{s2['name']}]"
            else:
                txt = f"Подключено (TUN КАСКАД, дефолт {def_name}): [{s1['name']}] → [{s2['name']}]"
            self.status_lbl.configure(text=txt, fg=GREEN)
        else:
            one = s1 or s2
            txt = f"Подключено (TUN): [{one['name']}]"
            self.status_lbl.configure(text=txt, fg=GREEN)
        self._log(f"[+] {txt}")

    def _check_xray_alive(self, proc: subprocess.Popen):
        if proc is not self.xray_proc:
            return
        rc = proc.poll()
        if rc is not None:
            self.status_lbl.configure(text=f"Ошибка Xray (код {rc}) — см. лог", fg=RED)
            self._log(f"[!] xray-client.exe завершился сразу после запуска (код {rc}). Если включён Happ, отключите его перед запуском TUN.")

    def _read_xray_output(self, proc: subprocess.Popen):
        log_path = os.path.join(DATA_DIR, "xray.log")
        try:
            for line in iter(proc.stdout.readline, ""):
                if not line:
                    break
                msg = line.strip()
                self._log(f"[xray] {msg}")
                try:
                    with open(log_path, "a", encoding="utf-8") as lf:
                        lf.write(msg + "\n")
                except Exception:
                    pass
        except Exception:
            pass

    def _on_routing_mode_change(self):
        self.routing_cfg["cascade"] = bool(self.cascade_var.get())
        if hasattr(self, "default_vpn_var"):
            self.routing_cfg["defaultVpn"] = self.default_vpn_var.get()
        self._update_slot_cards()
        self._refresh_rules_list()
        self._save_data()
        ks_only = bool(self.routing_cfg.get("killSwitch")) and has_blocking_rules(self.routing_cfg)
        if self.slot1_id or self.slot2_id or ks_only or self.xray_proc:
            self._apply_connection()

    def _check_ip_async(self):
        self.ip_lbl.configure(text="Проверяю IP...")
        def _run():
            ip = check_external_ip(None)
            self.after(0, lambda: self.ip_lbl.configure(text=f"Внешний IP: {ip}", fg=GREEN if "." in ip else RED))
        threading.Thread(target=_run, daemon=True).start()

    def _ping_selected_or_all(self):
        sel = self._get_selected_server()
        targets = [sel] if sel else list(self.servers)
        if not targets:
            return
        self._log(f"[*] Проверка пинга и рукопожатия для {len(targets)} серв...")

        def _worker():
            for srv in targets:
                proto = (srv.get("outbound") or {}).get("protocol", "")
                if proto == "hysteria" or srv.get("pool_outbounds"):
                    ok_204, p204 = check_proxy_204(XRAY_BIN, srv)
                    if ok_204:
                        srv["ping_text"] = f"204:{p204.split()[0]}ms"
                        self._log(f"    {srv['name']}: Proxy={p204}")
                    else:
                        srv["ping_text"] = "Proxy Err"
                        self._log(f"    {srv['name']}: Proxy FAIL ({p204})")
                    self.after(0, self._refresh_server_tree)
                    continue

                ok_tcp, tcp_res = check_tcp_ping(srv["address"], srv["port"])
                if not ok_tcp:
                    srv["ping_text"] = "TCP Err"
                    self._log(f"    {srv['name']}: TCP FAIL ({tcp_res})")
                else:
                    ok_tls, tls_res = check_tls_handshake(srv)
                    if not ok_tls:
                        srv["ping_text"] = f"TCP {tcp_res}ms | TLS Err"
                        self._log(f"    {srv['name']}: TCP={tcp_res}ms, TLS FAIL ({tls_res})")
                    else:
                        ok_204, p204 = check_proxy_204(XRAY_BIN, srv)
                        if ok_204:
                            srv["ping_text"] = f"{tls_res}ms | 204:{p204.split()[0]}ms"
                            self._log(f"    {srv['name']}: TCP={tcp_res}ms, TLS={tls_res}ms, Proxy={p204}")
                        else:
                            srv["ping_text"] = f"TLS {tls_res}ms | Err"
                            self._log(f"    {srv['name']}: TCP={tcp_res}ms, TLS={tls_res}ms, Proxy FAIL ({p204})")
                self.after(0, self._refresh_server_tree)
            self._save_data()

        threading.Thread(target=_worker, daemon=True).start()

    def _open_add_dialog(self):
        win = tk.Toplevel(self)
        win.title("Добавить подписку или ключ")
        win.geometry("580x350")
        win.configure(bg=PANEL)
        win.transient(self)
        win.lift()

        tk.Label(win, text="Вставьте URL подписки (https://...) ИЛИ ссылки (vless://, vmess://, trojan://, ss://) ИЛИ JSON:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=12, pady=(12, 6))
        txt = scrolledtext.ScrolledText(win, height=10, bg="#0b0e14", fg=FG, insertbackground="#ffffff", font=("Consolas", 9))
        txt.pack(fill=tk.BOTH, expand=True, padx=12, pady=4)
        txt.focus_force()

        def _paste_btn():
            try:
                clip = self.clipboard_get()
                txt.insert(tk.INSERT, clip)
            except Exception:
                pass
            txt.focus_set()

        def _submit():
            raw = txt.get("1.0", tk.END).strip()
            if not raw:
                return
            if raw.startswith("http://") or raw.startswith("https://"):
                urls = [u.strip() for u in raw.splitlines() if u.strip().startswith("http")]
                for u in urls:
                    if u not in self.subscriptions:
                        self.subscriptions.append(u)
                self._save_data()
                win.destroy()
                self._update_all_subs()
            else:
                added = parse_text_payload(raw, source="manual")
                if not added:
                    messagebox.showwarning("Не распознано", "Не удалось распознать ссылки или JSON.")
                    return
                self.servers.extend(added)
                self._save_data()
                self._refresh_server_tree()
                self._log(f"[+] Добавлено вручную серверов: {len(added)}")
                win.destroy()

        btn_row = tk.Frame(win, bg=PANEL)
        btn_row.pack(fill=tk.X, padx=12, pady=12)
        tk.Button(btn_row, text="Вставить из буфера", command=_paste_btn, bg=CARD, fg=FG, relief=tk.FLAT, pady=8, padx=14, font=("Segoe UI", 9, "bold"), cursor="hand2").pack(side=tk.LEFT, padx=(0, 8))
        tk.Button(btn_row, text="Добавить", command=_submit, bg=ACCENT, fg="#fff", relief=tk.FLAT, pady=8, font=("Segoe UI", 10, "bold"), cursor="hand2").pack(side=tk.LEFT, fill=tk.X, expand=True)

    def _update_all_subs(self):
        if not self.subscriptions:
            messagebox.showinfo("Подписки", "Список подписок пуст. Добавьте ссылку через '+ Подписка / Ключ'.")
            return
        self._log(f"[*] Обновление подписок ({len(self.subscriptions)})...")

        def _worker():
            manual = [s for s in self.servers if s.get("source") == "manual"]
            new_list = list(manual)
            for url in self.subscriptions:
                try:
                    items = fetch_subscription(url)
                    new_list.extend(items)
                    self._log(f"    [OK] {url}: загружено серверов: {len(items)}")
                except Exception as e:
                    self._log(f"    [FAIL] {url}: {e}")
                    new_list.extend([s for s in self.servers if s.get("source") == url])
            self.servers = new_list
            self._save_data()
            self.after(0, self._refresh_server_tree)

        threading.Thread(target=_worker, daemon=True).start()

    def _delete_selected(self):
        sel = self.tree.selection()
        if not sel:
            return
        sel_id = sel[0]
        if sel_id.startswith("grp:"):
            src = sel_id[4:]
            label = self._group_label(src)
            if not messagebox.askyesno("Удалить группу", f"Удалить группу «{label}» и все её серверы?"):
                return
            removed_ids = {s["id"] for s in self.servers if (s.get("source") or "manual") == src}
            if self.slot1_id in removed_ids:
                self.slot1_id = None
            if self.slot2_id in removed_ids:
                self.slot2_id = None
            self.servers = [s for s in self.servers if (s.get("source") or "manual") != src]
            if src in self.subscriptions:
                self.subscriptions.remove(src)
            self.collapsed_groups.discard(src)
            self._save_data()
            self._refresh_server_tree()
            self._update_slot_cards()
            return

        srv = self._get_server_by_id(sel_id)
        if not srv:
            return
        sid = srv["id"]
        if self.slot1_id == sid:
            self.slot1_id = None
        if self.slot2_id == sid:
            self.slot2_id = None
        self.servers = [s for s in self.servers if s["id"] != sid]
        self._save_data()
        self._refresh_server_tree()
        self._update_slot_cards()

    def _open_process_picker(self, parent_win: tk.Toplevel, on_select):
        pw = tk.Toplevel(parent_win)
        pw.title("Выбор из запущенных процессов Windows")
        pw.geometry("760x500")
        pw.configure(bg=PANEL)
        pw.transient(parent_win)
        pw.lift()

        sf = tk.Frame(pw, bg=PANEL, padx=10, pady=8)
        sf.pack(fill=tk.X)
        tk.Label(sf, text="Поиск:", bg=PANEL, fg=FG).pack(side=tk.LEFT)
        q_var = tk.StringVar()
        q_ent = tk.Entry(sf, textvariable=q_var, bg="#0b0e14", fg=FG, insertbackground="#fff", font=("Segoe UI", 9))
        q_ent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        q_ent.focus_set()

        ptree = ttk.Treeview(pw, columns=("name", "exe"), show="headings", selectmode="browse")
        ptree.heading("name", text="Имя процесса")
        ptree.heading("exe", text="Полный путь (.exe)")
        ptree.column("name", width=180)
        ptree.column("exe", width=540)
        ptree.pack(fill=tk.BOTH, expand=True, padx=10, pady=4)

        seen = {}
        for pr in psutil.process_iter(["name", "exe"]):
            try:
                nm = pr.info.get("name") or ""
                ex = pr.info.get("exe") or ""
                if nm and ex:
                    seen[(nm.lower(), ex.lower())] = (nm, ex)
            except Exception:
                pass
        all_procs = sorted(seen.values(), key=lambda x: x[0].lower())

        def _fill_procs(*_):
            q = q_var.get().strip().lower()
            for r in ptree.get_children():
                ptree.delete(r)
            for nm, ex in all_procs:
                if not q or q in nm.lower() or q in ex.lower():
                    ptree.insert("", tk.END, values=(nm, ex))

        q_var.trace_add("write", _fill_procs)
        _fill_procs()

        def _add_proc(use_full_path: bool):
            sel = ptree.selection()
            if not sel:
                return
            nm, ex = ptree.item(sel[0], "values")
            on_select(ex if use_full_path else nm)

        ptree.bind("<Double-1>", lambda _e: _add_proc(True))

        bf = tk.Frame(pw, bg=PANEL, padx=10, pady=10)
        bf.pack(fill=tk.X)
        tk.Button(bf, text="Добавить полный путь (.exe)", command=lambda: _add_proc(True), bg=ACCENT, fg="#fff", relief=tk.FLAT, pady=6, padx=12, cursor="hand2").pack(side=tk.LEFT, padx=(0, 8))
        tk.Button(bf, text="Добавить только имя процесса", command=lambda: _add_proc(False), bg=CARD, fg=FG, relief=tk.FLAT, pady=6, padx=12, cursor="hand2").pack(side=tk.LEFT)
        tk.Button(bf, text="Закрыть", command=pw.destroy, bg="#4b5563", fg=FG, relief=tk.FLAT, pady=6, padx=12, cursor="hand2").pack(side=tk.RIGHT)

    def _show_rules_tab(self):
        self.left_nb.select(self.tab_rules)

    def _build_rules_tab(self, parent: tk.Frame):
        self._mode_label_map = dict(RULE_MODES)
        self._mode_key_map = {v: k for k, v in RULE_MODES}
        mode_labels = [v for _, v in RULE_MODES]

        os.makedirs(LISTS_DIR, exist_ok=True)

        # Row 1: Add rule (site/domain/IP/process/.exe) + mode + buttons
        add_bar = tk.Frame(parent, bg=CARD, padx=8, pady=8)
        add_bar.pack(fill=tk.X, pady=(0, 6))

        tk.Label(
            add_bar,
            text="Добавить процесс, .exe, домен или IP (можно несколько через запятую):",
            bg=CARD, fg=MUTED, font=("Segoe UI", 8)
        ).pack(anchor="w", pady=(0, 4))

        row_add = tk.Frame(add_bar, bg=CARD)
        row_add.pack(fill=tk.X)

        self.new_rule_var = tk.StringVar()
        ent = tk.Entry(row_add, textvariable=self.new_rule_var, bg="#0b0e14", fg=FG, insertbackground="#fff", font=("Consolas", 9))
        ent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))

        self.new_mode_var = tk.StringVar(value=self._mode_label_map["only_any"])
        ttk.Combobox(row_add, textvariable=self.new_mode_var, state="readonly", width=23, values=mode_labels).pack(side=tk.LEFT, padx=(0, 6))

        def _add_entry():
            raw = self.new_rule_var.get().strip()
            if not raw:
                return
            mode_key = self._mode_key_map.get(self.new_mode_var.get(), "only_any")
            added = 0
            for item in re_split_patterns(raw):
                if self._append_rule(item, mode_key):
                    added += 1
            self.new_rule_var.set("")
            if added:
                self._commit_rules_change()

        ent.bind("<Return>", lambda _e: _add_entry())
        tk.Button(row_add, text="+ Добавить", command=_add_entry, bg=GREEN, fg="#0b0e14", relief=tk.FLAT, padx=12, pady=4, font=("Segoe UI", 9, "bold"), cursor="hand2").pack(side=tk.LEFT)

        row_pick = tk.Frame(add_bar, bg=CARD)
        row_pick.pack(fill=tk.X, pady=(6, 0))

        def _pick_proc():
            mode_key = self._mode_key_map.get(self.new_mode_var.get(), "only_any")
            def _on_pick(val: str):
                if self._append_rule(val, mode_key):
                    self._commit_rules_change()
            self._open_process_picker(self, _on_pick)

        def _browse_exe():
            path = filedialog.askopenfilename(parent=self, title="Выберите .exe приложения", filetypes=[("Программы (*.exe)", "*.exe"), ("Все файлы", "*.*")])
            if path:
                mode_key = self._mode_key_map.get(self.new_mode_var.get(), "only_any")
                if self._append_rule(os.path.normpath(path), mode_key):
                    self._commit_rules_change()

        def _import_happ():
            happ_cfg = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Happ", "config.json")
            if not os.path.exists(happ_cfg):
                messagebox.showinfo("Импорт из Happ", "Файл config.json от Happ не найден.", parent=self)
                return
            try:
                with open(happ_cfg, "r", encoding="utf-8") as f:
                    hc = json.load(f)
                added = 0
                for rule in hc.get("route", {}).get("rules", []):
                    for p in rule.get("process_path", []):
                        if self._append_rule(p, "direct"):
                            added += 1
                if added:
                    self._commit_rules_change()
                messagebox.showinfo("Импорт из Happ", f"Импортировано путей в «Без ВПН»: {added}", parent=self)
            except Exception as e:
                messagebox.showerror("Ошибка импорта", str(e), parent=self)

        tk.Button(row_pick, text="+ Процесс...", command=_pick_proc, bg=ACCENT2, fg="#fff", relief=tk.FLAT, padx=9, pady=3, font=("Segoe UI", 8, "bold"), cursor="hand2").pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(row_pick, text="+ .exe...", command=_browse_exe, bg=PANEL, fg=FG, relief=tk.FLAT, padx=9, pady=3, font=("Segoe UI", 8), cursor="hand2").pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(row_pick, text="Импорт из Happ (Без ВПН)", command=_import_happ, bg=PANEL, fg=FG, relief=tk.FLAT, padx=9, pady=3, font=("Segoe UI", 8), cursor="hand2").pack(side=tk.LEFT)

        # Row 2: Bundle File Selector & Editor (for pasting bulk IPs/domains)
        file_bar = tk.Frame(parent, bg=CARD, padx=8, pady=7)
        file_bar.pack(fill=tk.X, pady=(0, 6))

        tk.Label(file_bar, text="📁 Сборный файл:", bg=CARD, fg="#93c5fd", font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(0, 6))
        self.list_file_var = tk.StringVar()
        self.list_file_cb = ttk.Combobox(file_bar, textvariable=self.list_file_var, state="readonly", width=22)
        self.list_file_cb.pack(side=tk.LEFT, padx=(0, 6))

        def _reload_file_choices(select_name: str | None = None):
            files = sorted(f for f in os.listdir(LISTS_DIR) if f.lower().endswith(".txt"))
            if not files:
                sample = os.path.join(LISTS_DIR, "custom_ips.txt")
                with open(sample, "w", encoding="utf-8") as f:
                    f.write("# Вставьте IP-адреса, CIDR или домены (по одному в строке)\n")
                files = ["custom_ips.txt"]
            self.list_file_cb["values"] = files
            if select_name and select_name in files:
                self.list_file_var.set(select_name)
            elif self.list_file_var.get() not in files:
                self.list_file_var.set(files[0])

        def _open_file_editor(target_name: str | None = None):
            fname = (target_name or self.list_file_var.get() or "custom_ips.txt").strip()
            fpath = resolve_list_file_path(fname)
            ew = tk.Toplevel(self)
            ew.title(f"Редактор сборного файла — {fname}")
            ew.geometry("680x540")
            ew.configure(bg=PANEL)
            ew.transient(self)
            ew.lift()

            top_e = tk.Frame(ew, bg=PANEL, padx=12, pady=8)
            top_e.pack(fill=tk.X)
            tk.Label(top_e, text="Имя файла:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)
            name_var = tk.StringVar(value=fname)
            tk.Entry(top_e, textvariable=name_var, bg=CARD, fg=FG, insertbackground="#fff", width=26, font=("Consolas", 9)).pack(side=tk.LEFT, padx=8)
            tk.Label(top_e, text="(по одному IP / CIDR / домену / .exe в строке)", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT)

            txt = scrolledtext.ScrolledText(ew, bg="#0b0e14", fg=FG, insertbackground="#fff", font=("Consolas", 10), borderwidth=0)
            txt.pack(fill=tk.BOTH, expand=True, padx=12, pady=4)
            if os.path.isfile(fpath):
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    txt.insert("1.0", f.read())

            def _save_file_editor():
                new_name = name_var.get().strip() or "custom_ips.txt"
                if not new_name.lower().endswith(".txt"):
                    new_name += ".txt"
                save_path = resolve_list_file_path(new_name)
                os.makedirs(os.path.dirname(save_path), exist_ok=True)
                content = txt.get("1.0", "end-1c")
                with open(save_path, "w", encoding="utf-8") as f:
                    f.write(content)
                _reload_file_choices(new_name)
                mode_key = self._mode_key_map.get(self.new_mode_var.get(), "only_any")
                self._append_rule(f"@file:{new_name}", mode_key)
                self._commit_rules_change()
                ew.destroy()

            tk.Button(ew, text="Сохранить файл и применить к маршрутам", command=_save_file_editor, bg=GREEN, fg="#0b0e14", relief=tk.FLAT, pady=8, font=("Segoe UI", 10, "bold"), cursor="hand2").pack(fill=tk.X, padx=12, pady=10)

        def _new_bundle_file():
            idx = 1
            while os.path.exists(os.path.join(LISTS_DIR, f"list_{idx}.txt")):
                idx += 1
            _open_file_editor(f"list_{idx}.txt")

        def _add_selected_file():
            fname = self.list_file_var.get().strip()
            if not fname:
                return
            mode_key = self._mode_key_map.get(self.new_mode_var.get(), "only_any")
            if self._append_rule(f"@file:{fname}", mode_key):
                self._commit_rules_change()

        self._open_file_editor = _open_file_editor
        _reload_file_choices()

        tk.Button(file_bar, text="✏ Редактировать", command=lambda: _open_file_editor(), bg=ACCENT, fg="#fff", relief=tk.FLAT, padx=9, pady=3, font=("Segoe UI", 8, "bold"), cursor="hand2").pack(side=tk.LEFT, padx=(0, 4))
        tk.Button(file_bar, text="+ Новый файл", command=_new_bundle_file, bg=PANEL, fg=FG, relief=tk.FLAT, padx=8, pady=3, font=("Segoe UI", 8), cursor="hand2").pack(side=tk.LEFT, padx=(0, 4))
        tk.Button(file_bar, text="+ В маршруты", command=_add_selected_file, bg=GREEN, fg="#0b0e14", relief=tk.FLAT, padx=9, pady=3, font=("Segoe UI", 8, "bold"), cursor="hand2").pack(side=tk.LEFT)

        # Row 3: Search + DNS bar
        dns_bar = tk.Frame(parent, bg=PANEL, pady=4)
        dns_bar.pack(fill=tk.X)
        tk.Label(dns_bar, text="Фильтр:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT)
        self.rule_filter_var = tk.StringVar()
        self.rule_filter_var.trace_add("write", lambda *_: self._refresh_rules_list())
        tk.Entry(dns_bar, textvariable=self.rule_filter_var, bg="#0b0e14", fg=FG, insertbackground="#fff", width=22, font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(4, 12))

        tk.Label(dns_bar, text="Remote DNS:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT)
        self.rdns_var = tk.StringVar(value=self.routing_cfg.get("remoteDns", "8.8.8.8"))
        tk.Entry(dns_bar, textvariable=self.rdns_var, bg=CARD, fg=FG, insertbackground="#fff", width=12, font=("Consolas", 8)).pack(side=tk.LEFT, padx=(4, 10))

        tk.Label(dns_bar, text="Direct DNS:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.LEFT)
        self.ddns_var = tk.StringVar(value=self.routing_cfg.get("directDns", "77.88.8.8"))
        tk.Entry(dns_bar, textvariable=self.ddns_var, bg=CARD, fg=FG, insertbackground="#fff", width=12, font=("Consolas", 8)).pack(side=tk.LEFT, padx=(4, 10))

        tk.Button(dns_bar, text="✔ Применить", command=self._commit_rules_change, bg=ACCENT, fg="#fff", relief=tk.FLAT, padx=10, pady=2, font=("Segoe UI", 8, "bold"), cursor="hand2").pack(side=tk.RIGHT)

        # Row 4: Huge scrollable list of rules with right-hand dropdowns
        list_wrap = tk.Frame(parent, bg="#0b0e14")
        list_wrap.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

        self.rules_canvas = tk.Canvas(list_wrap, bg="#0b0e14", highlightthickness=0, borderwidth=0)
        rsb = tk.Scrollbar(list_wrap, orient=tk.VERTICAL, command=self.rules_canvas.yview)
        self.rules_inner = tk.Frame(self.rules_canvas, bg="#0b0e14")
        self.rules_inner.bind("<Configure>", lambda _e: self.rules_canvas.configure(scrollregion=self.rules_canvas.bbox("all")))
        self._rules_win_id = self.rules_canvas.create_window((0, 0), window=self.rules_inner, anchor="nw")
        self.rules_canvas.bind("<Configure>", lambda e: self.rules_canvas.itemconfigure(self._rules_win_id, width=e.width))
        self.rules_canvas.configure(yscrollcommand=rsb.set)
        self.rules_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        rsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.rules_canvas.bind("<MouseWheel>", lambda e: self.rules_canvas.yview_scroll(int(-1 * (e.delta / 120)), "units"))

    def _append_rule(self, pattern: str, mode_key: str) -> bool:
        pat = pattern.strip()
        if not pat:
            return False
        rules = self.routing_cfg.setdefault("rules", [])
        for r in rules:
            if r.get("pattern") == pat:
                r["mode"] = mode_key
                return True
        rules.append({"pattern": pat, "mode": mode_key})
        return True

    def _commit_rules_change(self):
        if hasattr(self, "rdns_var"):
            self.routing_cfg["remoteDns"] = self.rdns_var.get().strip() or "8.8.8.8"
            self.routing_cfg["directDns"] = self.ddns_var.get().strip()
        self._refresh_rules_list()
        self._update_slot_cards()
        self._save_data()
        ks_only = bool(self.routing_cfg.get("killSwitch")) and has_blocking_rules(self.routing_cfg)
        if self.slot1_id or self.slot2_id or ks_only or self.xray_proc:
            self._apply_connection()

    def _refresh_rules_list(self):
        if not hasattr(self, "rules_inner"):
            return
        for ch in self.rules_inner.winfo_children():
            ch.destroy()

        rules = self.routing_cfg.get("rules") or []
        flt = self.rule_filter_var.get().strip().lower() if hasattr(self, "rule_filter_var") else ""
        mode_labels = [v for _, v in RULE_MODES]
        mode_colors = {
            "only_any": "#60a5fa",
            "only_cascade": "#34d399",
            "only_1": "#3b82f6",
            "only_2": "#a78bfa",
            "block": "#ef4444",
            "direct": "#10b981",
        }
        kind_icons = {"app": "💻", "domain": "🌐", "ip": "🔢"}

        if not rules:
            def_txt = "ВПН 1 → ВПН 2 → Без ВПН" if self.routing_cfg.get("defaultVpn", "vpn-2") == "vpn-1" else "ВПН 2 → ВПН 1 → Без ВПН"
            tk.Label(
                self.rules_inner,
                text=f"Список пуст. Добавьте процесс, .exe, сайт, IP или сборный файл выше.\nВсё, чего нет в списке, идёт по дефолту: {def_txt}.",
                bg="#0b0e14", fg=MUTED, font=("Segoe UI", 9), pady=24
            ).pack()
            return

        for idx, r in enumerate(rules):
            pat = r.get("pattern", "")
            if flt and flt not in pat.lower():
                continue
            mode_key = r.get("mode", "only_any")
            is_file = pat.startswith("@file:")
            if is_file:
                fname = pat[6:]
                cnt = len(expand_rule_pattern(pat))
                icon = "📁"
                display_pat = f"{fname} ({cnt} записей)"
            else:
                cls = classify_mixed_entry(pat)
                icon = kind_icons.get(cls[0], "🌐") if cls else "🌐"
                display_pat = pat

            row = tk.Frame(self.rules_inner, bg=CARD, pady=4, padx=6)
            row.pack(fill=tk.X, padx=4, pady=2)

            # Color stripe & left controls
            tk.Frame(row, bg=mode_colors.get(mode_key, ACCENT), width=4).pack(side=tk.LEFT, fill=tk.Y, padx=(0, 6))
            tk.Button(row, text="↑", command=lambda i=idx: self._move_rule(i, -1), bg=PANEL, fg=MUTED, relief=tk.FLAT, width=2, font=("Segoe UI", 8), cursor="hand2").pack(side=tk.LEFT, padx=(0, 2))
            tk.Button(row, text="↓", command=lambda i=idx: self._move_rule(i, 1), bg=PANEL, fg=MUTED, relief=tk.FLAT, width=2, font=("Segoe UI", 8), cursor="hand2").pack(side=tk.LEFT, padx=(0, 6))
            tk.Label(row, text=icon, bg=CARD, fg=FG, font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(0, 4))

            # Pack RIGHT controls BEFORE expanding label so long paths never push dropdown/delete off-screen
            tk.Button(row, text="✕", command=lambda i=idx: self._delete_rule(i), bg="#4b5563", fg="#fff", relief=tk.FLAT, padx=6, pady=1, font=("Segoe UI", 8, "bold"), cursor="hand2").pack(side=tk.RIGHT, padx=(4, 0))

            var = tk.StringVar(value=self._mode_label_map.get(mode_key, self._mode_label_map["only_any"]))
            cb = ttk.Combobox(row, textvariable=var, state="readonly", width=22, values=mode_labels)
            cb.pack(side=tk.RIGHT, padx=(6, 0))
            cb.bind("<<ComboboxSelected>>", lambda _e, i=idx, v=var: self._change_rule_mode(i, v.get()))

            if is_file:
                tk.Button(
                    row, text="✏", command=lambda fn=pat[6:]: self._open_file_editor(fn),
                    bg=ACCENT, fg="#fff", relief=tk.FLAT, padx=6, pady=1, font=("Segoe UI", 8), cursor="hand2"
                ).pack(side=tk.RIGHT, padx=(4, 0))

            tk.Label(row, text=display_pat, bg=CARD, fg=FG, font=("Consolas", 9), anchor="w", width=1).pack(side=tk.LEFT, fill=tk.X, expand=True)

    def _change_rule_mode(self, idx: int, label: str):
        rules = self.routing_cfg.get("rules") or []
        if 0 <= idx < len(rules):
            rules[idx]["mode"] = self._mode_key_map.get(label, "only_any")
            self._commit_rules_change()

    def _move_rule(self, idx: int, delta: int):
        rules = self.routing_cfg.get("rules") or []
        nxt = idx + delta
        if 0 <= idx < len(rules) and 0 <= nxt < len(rules):
            rules[idx], rules[nxt] = rules[nxt], rules[idx]
            self._commit_rules_change()

    def _delete_rule(self, idx: int):
        rules = self.routing_cfg.get("rules") or []
        if 0 <= idx < len(rules):
            rules.pop(idx)
            self._commit_rules_change()

    def _open_json_dialog(self):
        s1 = self._get_server_by_id(self.slot1_id)
        s2 = self._get_server_by_id(self.slot2_id)
        sel = self._get_selected_server()
        ks_only = (not s1 and not s2) and bool(self.routing_cfg.get("killSwitch")) and has_blocking_rules(self.routing_cfg)
        try:
            if s1 or s2 or ks_only:
                cfg = build_xray_config(s1, s2, self.routing_cfg, tunnel_mode="tun", socks_port=SOCKS_PORT, http_port=HTTP_PORT, allow_killswitch_only=ks_only)
                title = "Редактор JSON — Активный config.json (TUN)"
            elif sel:
                cfg = build_xray_config(sel, None, self.routing_cfg, tunnel_mode="tun", socks_port=SOCKS_PORT, http_port=HTTP_PORT)
                title = f"Редактор JSON — [{sel['name']}]"
            else:
                messagebox.showinfo("Открыть JSON", "Выберите сервер в списке или включите ВПН.")
                return
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            return

        win = tk.Toplevel(self)
        win.title(title)
        win.geometry("900x680")
        win.configure(bg=BG)
        win.transient(self)
        win.lift()

        # Toolbar
        tb = tk.Frame(win, bg=PANEL, padx=10, pady=8)
        tb.pack(fill=tk.X)

        def tb_btn(text, cmd, bg=CARD):
            return tk.Button(tb, text=text, command=cmd, bg=bg, fg=FG, relief=tk.FLAT, padx=10, pady=4, font=("Segoe UI", 9), cursor="hand2")

        # Search frame inside toolbar
        search_var = tk.StringVar()
        search_entry = tk.Entry(tb, textvariable=search_var, bg="#0b0e14", fg=FG, insertbackground="#fff", width=20, font=("Segoe UI", 9))

        # Editor container (line numbers + text + scrollbars)
        ed_frame = tk.Frame(win, bg="#0b0e14")
        ed_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(6, 4))

        gutter = tk.Text(ed_frame, width=5, bg="#141821", fg="#64748b", font=("Consolas", 10), padx=6, pady=6, borderwidth=0, state=tk.DISABLED, takefocus=0)
        gutter.pack(side=tk.LEFT, fill=tk.Y)

        vbar = tk.Scrollbar(ed_frame, orient=tk.VERTICAL)
        vbar.pack(side=tk.RIGHT, fill=tk.Y)
        hbar = tk.Scrollbar(win, orient=tk.HORIZONTAL)
        hbar.pack(fill=tk.X, padx=10)

        box = tk.Text(
            ed_frame, bg="#0b0e14", fg="#e2e8f0", insertbackground="#ffffff",
            selectbackground="#2563eb", selectforeground="#ffffff",
            font=("Consolas", 10), wrap=tk.NONE, undo=True, maxundo=-1, autoseparators=True,
            padx=8, pady=6, borderwidth=0, yscrollcommand=vbar.set, xscrollcommand=hbar.set
        )
        box.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        def _on_vscroll(*args):
            box.yview(*args)
            gutter.yview(*args)

        vbar.configure(command=_on_vscroll)
        hbar.configure(command=box.xview)

        def _sync_mousewheel(event):
            delta = -1 * int(event.delta / 120)
            box.yview_scroll(delta, "units")
            gutter.yview_scroll(delta, "units")
            return "break"

        box.bind("<MouseWheel>", _sync_mousewheel)
        gutter.bind("<MouseWheel>", _sync_mousewheel)

        # Syntax & state tags
        box.tag_configure("cur_line", background="#172030")
        box.tag_configure("err_line", background="#5c1919")
        box.tag_configure("search_hit", background="#854d0e", foreground="#fef08a")
        box.tag_configure("json_key", foreground="#60a5fa")
        box.tag_configure("json_str", foreground="#34d399")
        box.tag_configure("json_num", foreground="#fbbf24")
        box.tag_configure("json_bool", foreground="#c084fc")
        box.tag_configure("json_brace", foreground="#f8fafc", font=("Consolas", 10, "bold"))
        box.tag_raise("sel")

        # Status bar
        sb = tk.Frame(win, bg=PANEL, padx=10, pady=5)
        sb.pack(fill=tk.X, side=tk.BOTTOM)
        pos_lbl = tk.Label(sb, text="Стр 1, Стб 1", bg=PANEL, fg=MUTED, font=("Segoe UI", 8))
        pos_lbl.pack(side=tk.LEFT)
        val_lbl = tk.Label(sb, text="✓ Валидный JSON", bg=PANEL, fg=GREEN, font=("Segoe UI", 8, "bold"))
        val_lbl.pack(side=tk.RIGHT)

        def _update_gutter_and_highlight(_event=None):
            content = box.get("1.0", "end-1c")
            line_count = content.count("\n") + 1

            gutter.configure(state=tk.NORMAL)
            gutter.delete("1.0", tk.END)
            gutter.insert("1.0", "\n".join(str(i) for i in range(1, line_count + 1)))
            gutter.configure(state=tk.DISABLED)
            top_frac, _ = box.yview()
            gutter.yview_moveto(top_frac)

            # Cursor position & current line highlight
            idx = box.index(tk.INSERT)
            ln, col = idx.split(".")
            pos_lbl.configure(text=f"Стр {ln}, Стб {int(col) + 1} | Строк: {line_count}")
            box.tag_remove("cur_line", "1.0", tk.END)
            box.tag_add("cur_line", f"{ln}.0", f"{ln}.end+1c")

            # Syntax highlighting
            for t in ("json_key", "json_str", "json_num", "json_bool", "json_brace", "err_line"):
                box.tag_remove(t, "1.0", tk.END)

            for m in re.finditer(r'("([^"\\]|\\.)*")\s*:', content):
                s_idx = f"1.0+{m.start(1)}c"
                e_idx = f"1.0+{m.end(1)}c"
                box.tag_add("json_key", s_idx, e_idx)

            for m in re.finditer(r':\s*("([^"\\]|\\.)*")|\[\s*("([^"\\]|\\.)*")|,\s*("([^"\\]|\\.)*")', content):
                grp = 1 if m.group(1) else (3 if m.group(3) else 5)
                if m.group(grp):
                    box.tag_add("json_str", f"1.0+{m.start(grp)}c", f"1.0+{m.end(grp)}c")

            for m in re.finditer(r'(?<=[:\[,\s])(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?=[\s,\]\}])', content):
                box.tag_add("json_num", f"1.0+{m.start(1)}c", f"1.0+{m.end(1)}c")

            for m in re.finditer(r'\b(true|false|null)\b', content):
                box.tag_add("json_bool", f"1.0+{m.start(1)}c", f"1.0+{m.end(1)}c")

            for m in re.finditer(r'[\{\}\[\]]', content):
                box.tag_add("json_brace", f"1.0+{m.start()}c", f"1.0+{m.end()}c")

            # Live JSON validation
            try:
                json.loads(content)
                val_lbl.configure(text="✓ Валидный JSON", fg=GREEN)
            except json.JSONDecodeError as je:
                val_lbl.configure(text=f"✗ Ошибка JSON: стр {je.lineno}, стб {je.colno} ({je.msg})", fg=RED)
                box.tag_add("err_line", f"{je.lineno}.0", f"{je.lineno}.end+1c")

        def _undo():
            try:
                box.edit_undo()
                _update_gutter_and_highlight()
            except tk.TclError:
                pass

        def _redo():
            try:
                box.edit_redo()
                _update_gutter_and_highlight()
            except tk.TclError:
                pass

        def _format_json():
            raw = box.get("1.0", "end-1c")
            try:
                parsed = json.loads(raw)
                pretty = json.dumps(parsed, ensure_ascii=False, indent=2)
                box.edit_separator()
                box.delete("1.0", tk.END)
                box.insert("1.0", pretty)
                box.edit_separator()
                _update_gutter_and_highlight()
            except json.JSONDecodeError as je:
                box.mark_set(tk.INSERT, f"{je.lineno}.{max(0, je.colno - 1)}")
                box.see(tk.INSERT)
                _update_gutter_and_highlight()
                messagebox.showerror("Ошибка синтаксиса JSON", f"Строка {je.lineno}, столбец {je.colno}:\n{je.msg}", parent=win)

        def _test_xray():
            raw = box.get("1.0", "end-1c")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as je:
                messagebox.showerror("Ошибка JSON", f"Сначала исправьте JSON (стр {je.lineno}): {je.msg}", parent=win)
                return
            tmp_chk = os.path.join(DATA_DIR, "_editor_check.json")
            with open(tmp_chk, "w", encoding="utf-8") as f:
                json.dump(parsed, f, ensure_ascii=False, indent=2)
            creationflags = 0x08000000 if os.name == "nt" else 0
            r = subprocess.run([XRAY_BIN, "run", "-test", "-c", tmp_chk], capture_output=True, text=True, creationflags=creationflags)
            if os.path.exists(tmp_chk):
                os.remove(tmp_chk)
            out = (r.stdout + "\n" + r.stderr).strip()
            if "Configuration OK" in out:
                messagebox.showinfo("Тест Xray", "Конфигурация Xray полностью валидна (Configuration OK)!", parent=win)
            else:
                messagebox.showerror("Ошибка ядра Xray", out[-1000:], parent=win)

        def _apply_custom_json():
            raw = box.get("1.0", "end-1c")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as je:
                messagebox.showerror("Ошибка JSON", f"Строка {je.lineno}, столбец {je.colno}:\n{je.msg}", parent=win)
                return
            self._stop_xray()
            with open(ACTIVE_CFG_FILE, "w", encoding="utf-8") as f:
                json.dump(parsed, f, ensure_ascii=False, indent=2)
            env = os.environ.copy()
            env["XRAY_LOCATION_ASSET"] = CORE_DIR
            creationflags = 0x08000000 if os.name == "nt" else 0
            self.xray_proc = subprocess.Popen(
                [XRAY_BIN, "run", "-c", ACTIVE_CFG_FILE],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, creationflags=creationflags
            )
            threading.Thread(target=self._read_xray_output, args=(self.xray_proc,), daemon=True).start()
            self.status_lbl.configure(text="Подключено (Кастомный JSON)", fg=GREEN)
            self._log("[+] Запущен кастомный config.json из редактора.")
            win.destroy()

        def _copy():
            self.clipboard_clear()
            self.clipboard_append(box.get("1.0", "end-1c"))
            val_lbl.configure(text="📋 Скопировано в буфер!", fg="#60a5fa")

        def _find_next(_event=None):
            q = search_var.get()
            box.tag_remove("search_hit", "1.0", tk.END)
            if not q:
                return
            pos = box.search(q, box.index(tk.INSERT) + "+1c", stopindex=tk.END, nocase=True)
            if not pos:
                pos = box.search(q, "1.0", stopindex=tk.END, nocase=True)
            if pos:
                end_pos = f"{pos}+{len(q)}c"
                box.tag_add("search_hit", pos, end_pos)
                box.tag_remove("sel", "1.0", tk.END)
                box.tag_add("sel", pos, end_pos)
                box.mark_set(tk.INSERT, end_pos)
                box.see(pos)

        # Smart Tab & Enter indent
        def _on_tab(_event):
            box.insert(tk.INSERT, "  ")
            return "break"

        def _on_return(_event):
            ln = box.index(tk.INSERT).split(".")[0]
            line_text = box.get(f"{ln}.0", tk.INSERT)
            indent = len(line_text) - len(line_text.lstrip(" "))
            if line_text.rstrip().endswith(("{", "[")):
                indent += 2
            box.insert(tk.INSERT, "\n" + (" " * indent))
            _update_gutter_and_highlight()
            return "break"

        box.bind("<Tab>", _on_tab)
        box.bind("<Return>", _on_return)
        box.bind("<KeyRelease>", _update_gutter_and_highlight)
        box.bind("<ButtonRelease-1>", _update_gutter_and_highlight)
        win.bind("<Control-f>", lambda e: (search_entry.focus_set(), "break"))
        search_entry.bind("<Return>", _find_next)

        tb_btn("↶ Отменить", _undo).pack(side=tk.LEFT, padx=(0, 4))
        tb_btn("↷ Повторить", _redo).pack(side=tk.LEFT, padx=(0, 8))
        tb_btn("{ } Формат", _format_json).pack(side=tk.LEFT, padx=(0, 4))
        tb_btn("✓ Тест Xray", _test_xray).pack(side=tk.LEFT, padx=(0, 4))
        tb_btn("Копировать", _copy).pack(side=tk.LEFT, padx=(0, 4))
        tb_btn("Применить и запустить", _apply_custom_json, bg=GREEN).pack(side=tk.LEFT, padx=(0, 12))

        tb_btn("Найти", _find_next).pack(side=tk.RIGHT, padx=(4, 0))
        search_entry.pack(side=tk.RIGHT, padx=2)
        tk.Label(tb, text="Поиск:", bg=PANEL, fg=MUTED, font=("Segoe UI", 8)).pack(side=tk.RIGHT, padx=(0, 4))

        box.insert("1.0", json.dumps(cfg, ensure_ascii=False, indent=2))
        box.edit_reset()
        _update_gutter_and_highlight()
        box.focus_force()

    def _toggle_autostart(self):
        want = bool(self.autostart_var.get())
        ok, err = set_autostart(want, os.path.abspath(__file__))
        if not ok:
            self.autostart_var.set(is_autostart_enabled())
            messagebox.showwarning(
                "Автозапуск Windows",
                f"Не удалось изменить задачу автозапуска:\n{err}\n\n"
                "Для автозапуска TUN-режима без запроса UAC запустите ZetrayanVPN от имени Администратора.",
                parent=self,
            )
            return
        self._log(f"[+] Автозапуск с Windows {'включён (в трей с правами Admin)' if want else 'отключён'}.")

    def _init_tray(self):
        if self._tray_icon is not None:
            return
        try:
            tray_img = Image.open(self._icon_png).resize((64, 64), Image.Resampling.LANCZOS)
        except Exception:
            tray_img = Image.new("RGBA", (64, 64), (59, 130, 246, 255))

        menu = pystray.Menu(
            pystray.MenuItem("Открыть ZetrayanVPN", lambda _icon, _item: self.after(0, self._show_from_tray), default=True),
            pystray.MenuItem("Включить сохранённые ВПН", lambda _icon, _item: self.after(0, self._connect_saved_pair)),
            pystray.MenuItem("Отключить всё", lambda _icon, _item: self.after(0, self._disconnect_all)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Выход", lambda _icon, _item: self.after(0, self._on_close)),
        )
        self._tray_icon = pystray.Icon("ZetrayanVPN", tray_img, "ZetrayanVPN", menu)
        try:
            self._tray_icon.run_detached()
        except Exception as e:
            self._log(f"[!] Трей недоступен: {e}")
            self._tray_icon = None

    def _connect_saved_pair(self):
        fav1 = self._get_server_by_id(self.fav_slot1_id)
        fav2 = self._get_server_by_id(self.fav_slot2_id)
        if not fav1 and not fav2:
            self._show_from_tray()
            messagebox.showinfo("Избранные ВПН", "Сначала выберите и включите хотя бы один ВПН — он сохранится в кнопке.", parent=self)
            return
        if fav1 and not self.slot1_id:
            self._assign_slot(1, srv_override=fav1)
        if fav2 and not self.slot2_id:
            self._assign_slot(2, srv_override=fav2)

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

    def _stop_tray(self):
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None

    def _on_close(self):
        self._stop_tray()
        self._stop_xray()
        self._save_data()
        self.destroy()


if __name__ == "__main__":
    if not is_admin() and "--no-elevate" not in sys.argv and "--elevated" not in sys.argv:
        if relaunch_as_admin():
            sys.exit(0)
    app = ZetrayanApp()
    app.mainloop()
