import math
import os
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFilter


def _create_base_icon(size: int = 512) -> Image.Image:
    """Рисует крупный векторно-гладкий значок ZetrayanVPN (щит + молния Z + каскадные узлы)."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    cx = size / 2
    cy = size / 2
    pad = size * 0.05

    # Внешний округлый фон (тёмно-синий градиентный бейдж)
    r_bg = size * 0.22
    draw.rounded_rectangle(
        [pad, pad, size - pad, size - pad],
        radius=r_bg,
        fill=(13, 18, 32, 255),
        outline=(56, 189, 248, 220),
        width=max(2, int(size * 0.022)),
    )

    # Мягкое свечение внутри щита
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse(
        [size * 0.16, size * 0.14, size * 0.84, size * 0.84],
        fill=(59, 130, 246, 85),
    )
    gd.ellipse(
        [size * 0.28, size * 0.28, size * 0.88, size * 0.88],
        fill=(139, 92, 246, 75),
    )
    glow = glow.filter(ImageFilter.GaussianBlur(radius=size * 0.08))
    img = Image.alpha_composite(img, glow)
    draw = ImageDraw.Draw(img)

    # Контур щита
    shield = [
        (cx, size * 0.14),
        (size * 0.80, size * 0.24),
        (size * 0.77, size * 0.56),
        (cx, size * 0.86),
        (size * 0.23, size * 0.56),
        (size * 0.20, size * 0.24),
    ]
    draw.polygon(shield, fill=(20, 28, 48, 245), outline=(96, 165, 250, 255))
    # Внутренняя тонкая кайма щита
    inner_shield = [
        (cx + (x - cx) * 0.88, cy + (y - cy) * 0.88) for x, y in shield
    ]
    draw.line(inner_shield + [inner_shield[0]], fill=(139, 92, 246, 190), width=max(2, int(size * 0.012)), joint="curve")

    # Буква Z / молния в центре
    z_pts = [
        (size * 0.34, size * 0.34),
        (size * 0.66, size * 0.34),
        (size * 0.44, size * 0.50),
        (size * 0.67, size * 0.50),
        (size * 0.35, size * 0.69),
        (size * 0.66, size * 0.69),
    ]
    # Свечение под Z
    z_glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    zgd = ImageDraw.Draw(z_glow)
    zgd.line(z_pts, fill=(56, 189, 248, 170), width=max(6, int(size * 0.08)), joint="curve")
    z_glow = z_glow.filter(ImageFilter.GaussianBlur(radius=size * 0.03))
    img = Image.alpha_composite(img, z_glow)
    draw = ImageDraw.Draw(img)

    draw.line(z_pts, fill=(224, 242, 254, 255), width=max(4, int(size * 0.052)), joint="curve")

    # Два узла каскада (голубой и фиолетовый с белой точкой)
    node_r = size * 0.045
    for (nx, ny), col in [
        ((size * 0.34, size * 0.34), (56, 189, 248, 255)),
        ((size * 0.66, size * 0.69), (167, 139, 250, 255)),
    ]:
        draw.ellipse([nx - node_r, ny - node_r, nx + node_r, ny + node_r], fill=col, outline=(255, 255, 255, 230), width=max(1, int(size * 0.008)))

    return img


def ensure_icons(assets_dir: str) -> tuple[str, str]:
    """Создаёт icon.png (256x256) и multi-size icon.ico, возвращает пути (ico, png)."""
    os.makedirs(assets_dir, exist_ok=True)
    ico_path = os.path.join(assets_dir, "icon.ico")
    png_path = os.path.join(assets_dir, "icon.png")

    if not (os.path.exists(ico_path) and os.path.exists(png_path)):
        hi = _create_base_icon(512)
        png_img = hi.resize((256, 256), Image.Resampling.LANCZOS)
        png_img.save(png_path, format="PNG")
        hi.save(
            ico_path,
            format="ICO",
            sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)],
        )
    return ico_path, png_path


def get_pythonw_path() -> str:
    exe_dir = os.path.dirname(sys.executable)
    pw = os.path.join(exe_dir, "pythonw.exe")
    return pw if os.path.exists(pw) else sys.executable


def is_autostart_enabled(task_name: str = "ZetrayanVPN") -> bool:
    if os.name != "nt":
        return False
    creationflags = 0x08000000
    r = subprocess.run(
        ["schtasks", "/Query", "/TN", task_name],
        capture_output=True, text=True, creationflags=creationflags,
    )
    return r.returncode == 0


def set_autostart(enabled: bool, main_script: str, task_name: str = "ZetrayanVPN") -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Автозапуск поддерживается только на Windows."
    creationflags = 0x08000000
    if enabled:
        if getattr(sys, "frozen", False):
            cmd = f'"{os.path.abspath(sys.executable)}" --tray'
        else:
            pythonw = get_pythonw_path()
            cmd = f'"{pythonw}" "{main_script}" --tray'
        r = subprocess.run(
            [
                "schtasks", "/Create",
                "/TN", task_name,
                "/TR", cmd,
                "/SC", "ONLOGON",
                "/RL", "HIGHEST",
                "/F",
            ],
            capture_output=True, text=True, creationflags=creationflags,
        )
    else:
        r = subprocess.run(
            ["schtasks", "/Delete", "/TN", task_name, "/F"],
            capture_output=True, text=True, creationflags=creationflags,
        )
    if r.returncode == 0:
        return True, "ok"
    err = (r.stderr or r.stdout or f"Код {r.returncode}").strip()
    return False, err


def render_power_circle(size: int, state: str, accent_rgb: tuple[int, int, int], hover: bool = False) -> Image.Image:
    """Рисует сглаженную (4x supersampling) круглую кнопку питания с обводкой состояния."""
    scale = 4
    S = size * scale
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    if state == "on":
        ring = (16, 185, 129, 255)
        fill = (10, 88, 66, 255) if hover else (6, 78, 59, 255)
        fg = (236, 253, 245, 255)
        glow_col = (16, 185, 129, 95)
    elif state == "busy":
        ring = (245, 158, 11, 255)
        fill = (55, 40, 14, 255)
        fg = (254, 243, 199, 255)
        glow_col = (245, 158, 11, 80)
    elif state == "ready":
        ring = (*accent_rgb, 255)
        fill = (32, 41, 61, 255) if hover else (22, 29, 44, 255)
        fg = (241, 245, 249, 255)
        glow_col = (*accent_rgb, 70)
    else:  # "off"
        ring = (100, 116, 139, 220) if hover else (71, 85, 105, 200)
        fill = (28, 34, 48, 255) if hover else (20, 25, 36, 255)
        fg = (148, 163, 184, 255)
        glow_col = None

    pad = int(S * 0.08)
    if glow_col:
        glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        gd = ImageDraw.Draw(glow)
        gd.ellipse([pad, pad, S - pad, S - pad], outline=glow_col, width=int(S * 0.07))
        glow = glow.filter(ImageFilter.GaussianBlur(radius=S * 0.035))
        img = Image.alpha_composite(img, glow)
        d = ImageDraw.Draw(img)

    # Основной круг + яркая обводка
    ring_w = int(S * 0.055)
    d.ellipse([pad, pad, S - pad, S - pad], fill=fill, outline=ring, width=ring_w)

    # Внутренняя тонкая кайма
    ipad = pad + ring_w + int(S * 0.025)
    d.ellipse([ipad, ipad, S - ipad, S - ipad], outline=(255, 255, 255, 22), width=max(2, scale))

    # Символ питания (дуга + вертикальная черта)
    cx, cy = S / 2, S * 0.45
    r_ico = S * 0.16
    lw = max(4, int(S * 0.042))
    d.arc(
        [cx - r_ico, cy - r_ico, cx + r_ico, cy + r_ico],
        start=-55, end=235, fill=fg, width=lw
    )
    d.line([(cx, cy - r_ico * 1.15), (cx, cy - r_ico * 0.1)], fill=fg, width=lw)

    # Короткая подпись снизу внутри круга (ВКЛ / ОТКЛ / ...)
    # Используем базовые векторные штрихи? Нет, ImageFont default/segoeui:
    from PIL import ImageFont
    label = "ОТКЛ" if state == "on" else ("..." if state == "busy" else "ВКЛ")
    font = None
    for fname in ("segoeuib.ttf", "arialbd.ttf", "DejaVuSans-Bold.ttf"):
        try:
            font = ImageFont.truetype(fname, int(S * 0.125))
            break
        except Exception:
            pass
    if font is None:
        font = ImageFont.load_default()
    bbox = d.textbbox((0, 0), label, font=font)
    tw = bbox[2] - bbox[0]
    d.text((cx - tw / 2, S * 0.67), label, fill=fg, font=font)

    return img.resize((size, size), Image.Resampling.LANCZOS)

