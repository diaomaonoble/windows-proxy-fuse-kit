"""Read-only four-fuse display plus explicitly requested original safe starts.

Safety decisions belong exclusively to monitor_model.make_view. This module
validates the display contract, never changes a guard, proxy, node or baseline.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import sys
import threading
import time

ROW_IDS = ("native", "sandbox1", "sandbox2", "sandbox3", "sandbox4", "antigravity")
ROW_NAMES = ("Slot A · Primary", "Slot B · Box 1", "Slot C · Box 2", "Slot D · Box 3", "Slot E · Box 4", "Slot F · App 1")
ROW_FIELDS = ("id", "name", "node", "color", "headline", "heartbeat", "dns", "uptime", "pid", "detail", "checked_time")
COLORS = {"green": "#178653", "amber": "#b77700", "red": "#c33636"}
COLOR_WORDS = {"green": "绿", "amber": "黄", "red": "红"}
# Apple Liquid Glass (macOS Tahoe / iOS 26 Dark Glassmorphism); COLORS 保持不变兼容托盘与测试
BG = "#060912"          # 深邃暗夜曜石底色
BG_BAR = "#080c18"      # 窗口边缘暗底
HEADER_BG = "#080c18"   # 顶栏底色
CARD = "#0d1322"        # 离线暗玻璃参考色
CARD_ON = "#121f33"     # 在线亮玻璃参考色
CARD_INNER = "#0a101d"  # 内槽色
BORDER = "#2a364d"      # 静默玻璃边
BORDER_ON = "#a7f3d0"   # 通电高光边
BORDER_HI = "#ffffff"   # 悬停镜面高光边
INK = "#f5f7fa"         # Apple 纯白主文字
MUTED = "#8e9db5"       # Apple 次级文字
CYAN = "#64d2ff"        # Apple System Cyan (Dark)
VIOLET = "#bf5af2"      # Apple System Purple (Dark)
BRAND = "#0a84ff"       # Apple System Blue (Dark)
BRAND_SOFT = "#e5f1ff"  # 浅蓝高光文字
UI_STATUS = {
    "green": {
        "fg": "#30d158", "text": "#e8fff0", "pill_bg": "#0b2e1e", "pill_border": "#30d158",
        "halo": "#30d158", "node_fg": "#d4e6f9", "trace": "#5de6c5",
        "trace_hi": "#ffffff", "card_bg": "#0f2433", "card_border": "#7ee8cc",
        "tube_bg": "#081c28", "tube_border": "#8df2d8", "relay_bg": "#0d2536",
        "relay_border": "#6ee7c8", "relay_fg": "#eefcf8", "tag": "放行",
    },
    "amber": {
        "fg": "#ffd60a", "text": "#fff9db", "pill_bg": "#332506", "pill_border": "#ffd60a",
        "halo": "#ff9f0a", "node_fg": "#fde68a", "trace": "#ff9f0a",
        "trace_hi": "#fff3b0", "card_bg": "#241c0d", "card_border": "#ffd60a",
        "tube_bg": "#211708", "tube_border": "#ffd60a", "relay_bg": "#261d0d",
        "relay_border": "#ff9f0a", "relay_fg": "#fef3c7", "tag": "关闸",
    },
    "red": {
        "fg": "#ff453a", "text": "#ffd7d5", "pill_bg": "#2b1218", "pill_border": "#8c303a",
        "halo": "#5c1b22", "node_fg": "#7f90aa", "trace": "#253147",
        "trace_hi": "#485c7a", "card_bg": "#0d1320", "card_border": "#26334a",
        "tube_bg": "#090f1a", "tube_border": "#2f3d56", "relay_bg": "#0e1524",
        "relay_border": "#2a3852", "relay_fg": "#8fa0b8", "tag": "离线",
    },
}

# 逻辑尺寸按 96 DPI（100% 缩放）书写；Apple Liquid Glass 一屏全览全景比例
BASE_WIDTH, BASE_HEIGHT = 1280, 756
BASE_MIN_WIDTH, BASE_MIN_HEIGHT = 900, 650
BASE_PT = {              # 逻辑磅值；Tk 自己换算 DPI，全部 ≥12pt
    "title": 18, "body": 12, "small": 12, "row_name": 13,
}
DPI_FALLBACK = 96.0
APP_USER_MODEL_ID = "ProxyFuseMonitor.Observer.v1"


def enable_per_monitor_dpi():
    """在创建任何窗口之前声明自身 DPI 感知，让界面按真实分辨率绘制。

    返回实际生效档位字符串，供 runtime 记录。失败不抛异常：退回系统缩放，
    只是仍然发虚，不会影响任何只读监控逻辑。
    """
    import ctypes
    user32 = ctypes.windll.user32
    try:
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return "per-monitor-v2"
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return "per-monitor"
    except (AttributeError, OSError):
        pass
    try:
        user32.SetProcessDPIAware()
        return "system"
    except (AttributeError, OSError):
        return "unaware"


def system_dpi(default=DPI_FALLBACK):
    """主显示器 DPI。窗口尚未映射时 GetDpiForWindow 会返回 96，须用它兜底。"""
    import ctypes
    try:
        dpi = int(ctypes.windll.user32.GetDpiForSystem())
        if dpi > 0:
            return float(dpi)
    except (AttributeError, OSError, TypeError):
        pass
    return float(default)


def window_dpi(hwnd, default=DPI_FALLBACK):
    """读该窗口所在显示器的真实 DPI；取不到时按 96 处理（等同不缩放）。"""
    import ctypes
    user32 = ctypes.windll.user32
    try:
        dpi = int(user32.GetDpiForWindow(hwnd))
        if dpi > 0:
            return float(dpi)
    except (AttributeError, OSError, TypeError):
        pass
    try:
        dpi = int(user32.GetDpiForSystem())
        if dpi > 0:
            return float(dpi)
    except (AttributeError, OSError, TypeError):
        pass
    return float(default)


def effective_dpi(hwnd):
    """窗口尚未映射时 GetDpiForWindow 返回 96；与主屏 DPI 取大值，避免误判为 100%。"""
    return max(window_dpi(hwnd), system_dpi())


def set_process_app_user_model_id(app_id=APP_USER_MODEL_ID):
    """绑定独立 Windows AppUserModelID，避免与其它 pythonw.exe 快捷方式串用任务栏图标。"""
    import ctypes
    try:
        return int(ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(str(app_id))) == 0
    except (AttributeError, OSError, ValueError):
        return False


def _window_relaunch_command(root_dir):
    import subprocess
    pyw = str(Path(sys.executable).with_name("pythonw.exe"))
    return subprocess.list2cmdline([pyw, "-B", str(Path(root_dir) / "independent_start.py"), "observer"])


def apply_window_taskbar_identity(hwnd, icon_path, app_id=APP_USER_MODEL_ID,
                                  display_name="AI保险丝", relaunch_command=None):
    """为顶层窗口写入独立任务栏 AppID、固定图标资源与高 DPI WM_SETICON。"""
    hicons = []
    if not hwnd:
        return tuple(hicons)
    try:
        import pythoncom
        from win32com.propsys import propsys, pscon
        store = propsys.SHGetPropertyStoreForWindow(int(hwnd), propsys.IID_IPropertyStore)
        store.SetValue(pscon.PKEY_AppUserModel_ID, propsys.PROPVARIANTType(str(app_id), pythoncom.VT_LPWSTR))
        if display_name:
            store.SetValue(pscon.PKEY_AppUserModel_RelaunchDisplayNameResource,
                           propsys.PROPVARIANTType(str(display_name), pythoncom.VT_LPWSTR))
        if icon_path and Path(icon_path).is_file():
            store.SetValue(pscon.PKEY_AppUserModel_RelaunchIconResource,
                           propsys.PROPVARIANTType(f"{Path(icon_path)},0", pythoncom.VT_LPWSTR))
        if relaunch_command:
            store.SetValue(pscon.PKEY_AppUserModel_RelaunchCommand,
                           propsys.PROPVARIANTType(str(relaunch_command), pythoncom.VT_LPWSTR))
    except Exception:
        pass
    try:
        import ctypes
        import win32gui
        if icon_path and Path(icon_path).is_file():
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.LoadImageW.argtypes = (
                ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint,
                ctypes.c_int, ctypes.c_int, ctypes.c_uint,
            )
            user32.LoadImageW.restype = ctypes.c_void_p
            big_size = max(32, int(user32.GetSystemMetrics(11) or 32))
            small_size = max(16, int(user32.GetSystemMetrics(49) or 16))
            hbig = user32.LoadImageW(None, str(icon_path), 1, big_size, big_size, 0x00000010)
            hsmall = user32.LoadImageW(None, str(icon_path), 1, small_size, small_size, 0x00000010)
            if hbig:
                win32gui.SendMessage(int(hwnd), 0x0080, 1, int(hbig))
                hicons.append(int(hbig))
            if hsmall:
                win32gui.SendMessage(int(hwnd), 0x0080, 0, int(hsmall))
                hicons.append(int(hsmall))
    except Exception:
        pass
    return tuple(hicons)


def clear_window_taskbar_identity(hwnd):
    """销毁窗口前清空窗口级 IPropertyStore，遵循 Win32 任务栏资源释放规范。"""
    if not hwnd:
        return
    try:
        import pythoncom
        from win32com.propsys import propsys, pscon
        store = propsys.SHGetPropertyStoreForWindow(int(hwnd), propsys.IID_IPropertyStore)
        empty = propsys.PROPVARIANTType(None, pythoncom.VT_EMPTY)
        for key in (
            pscon.PKEY_AppUserModel_ID,
            pscon.PKEY_AppUserModel_RelaunchIconResource,
            pscon.PKEY_AppUserModel_RelaunchDisplayNameResource,
            pscon.PKEY_AppUserModel_RelaunchCommand,
        ):
            store.SetValue(key, empty)
    except Exception:
        pass


def apply_dark_titlebar(hwnd):
    """启用 Windows 11 原生深色标题栏与暗色边框，让窗口顶栏与赛博暗色面板无缝融合。"""
    if not hwnd:
        return
    try:
        import ctypes
        dwmapi = ctypes.windll.dwmapi
        dark = ctypes.c_int(1)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10 1903+)
            dwmapi.DwmSetWindowAttribute(int(hwnd), attr, ctypes.byref(dark), ctypes.sizeof(dark))
        # COLORREF = 0x00BBGGRR: caption #0b0d1a, text #f8fafc, border #352b5e
        caption = ctypes.c_int(0x00140A07)
        text_col = ctypes.c_int(0x00FAF7F5)
        border = ctypes.c_int(0x00463226)
        dwmapi.DwmSetWindowAttribute(int(hwnd), 35, ctypes.byref(caption), ctypes.sizeof(caption))
        dwmapi.DwmSetWindowAttribute(int(hwnd), 36, ctypes.byref(text_col), ctypes.sizeof(text_col))
        dwmapi.DwmSetWindowAttribute(int(hwnd), 34, ctypes.byref(border), ctypes.sizeof(border))
    except Exception:
        pass


def _short_transit_name(raw_name):
    if not raw_name or not isinstance(raw_name, str):
        return None
    name = raw_name.strip()
    for prefix in ("A-", "F-", "G-", "H-", "TW - ", "US - ", "JP - "):
        if name.startswith(prefix):
            name = name[len(prefix):]
    for suffix in ("-Transit", " Transit"):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
    name = name.replace(" - ", "-").strip()
    return name[:18] if name else None


def discover_transit_map(demo_mode=False):
    """只读读取各实例 proxy config 的 dialer-proxy 名称，仅用于拓扑展示；绝不读取或暴露凭据。"""
    if demo_mode:
        return {}
    result = {}
    try:
        import yaml
        local = Path(os.environ.get("LOCALAPPDATA", ""))
        candidates = {
            "native": local / "ProxyFuseKit" / "slot_a" / "config.yaml",
            "sandbox1": local / "ProxyFuseKit" / "slot_b" / "config.yaml",
            "sandbox2": local / "ProxyFuseKit" / "slot_c" / "config.yaml",
            "sandbox3": local / "ProxyFuseKit" / "slot_d" / "config.yaml",
            "sandbox4": local / "ProxyFuseKit" / "slot_e" / "config.yaml",
            "antigravity": local / "ProxyFuseKit" / "slot_f" / "config.yaml",
            "antigravity_la": local / "ProxyFuseKit" / "slot_g" / "config.yaml",
            "antigravity_h": local / "ProxyFuseKit" / "slot_h" / "config.yaml",
        }
        for iid, cfg_path in candidates.items():
            if not cfg_path.is_file():
                continue
            try:
                doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8", errors="ignore"))
                proxies = doc.get("proxies") if isinstance(doc, dict) else None
                if isinstance(proxies, list):
                    for pr in proxies:
                        if isinstance(pr, dict) and pr.get("dialer-proxy"):
                            short = _short_transit_name(str(pr.get("dialer-proxy")))
                            if short:
                                result[iid] = short
                                break
            except Exception:
                continue
    except Exception:
        pass
    return result


def _render_apple_wallpaper(width, height):
    """加载星空与全球 AI 娘化星图轮廓壁纸（无素材时自动回退程序化深邃星空）。"""
    import math
    from PIL import Image, ImageDraw

    w = max(64, int(width))
    h = max(64, int(height))
    asset = Path(__file__).resolve().parents[1] / "assets" / "starry_ai_constellations.png"
    if asset.is_file():
        try:
            with Image.open(asset) as src:
                return src.convert("RGB").resize((w, h), Image.Resampling.LANCZOS)
        except Exception:
            pass

    # 兜底程序化深邃星空
    sw, sh = 240, max(64, round(240 * h / max(1, w)))
    base = Image.new("RGB", (sw, sh), (3, 6, 15))
    px = base.load()
    for y in range(sh):
        ny = y / max(1, sh - 1)
        for x in range(sw):
            nx = x / max(1, sw - 1)
            mw = math.exp(-(((ny - (0.78 - 0.54 * nx)) * 4.0) ** 2))
            r = 4 + 4 * (1.0 - ny) + 10 * mw
            g = 6 + 6 * (1.0 - ny) + 18 * mw
            b = 14 + 12 * (1.0 - ny) + 38 * mw
            px[x, y] = (int(r), int(g), int(b))
    img = base.resize((w, h), Image.Resampling.BICUBIC)
    d = ImageDraw.Draw(img)
    for i in range(420):
        sx = int(((i * 0.61803398875 + 0.07) % 1.0) * w)
        sy = int(((i * 0.38196601125 * 1.73205 + 0.11) % 1.0) * h)
        c = 170 + (i % 4) * 24
        d.point((sx, sy), fill=(c, min(255, c + 12), 255))
    return img




_AI_BRAND_BADGE_CACHE = {}


def _detect_ai_brand(text):
    """Detect optional AI brand key from slot label or brand hint."""
    s = str(text or "").lower()
    if "chatgpt" in s or "openai" in s or "gpt" in s:
        return "chatgpt"
    if "gemini" in s or "antigravity" in s:
        return "gemini"
    if "claude" in s or "anthropic" in s:
        return "claude"
    if "grok" in s or "xai" in s:
        return "grok"
    return None


def _render_ai_brand_badge(brand, size_px, color_key="green"):
    """Render a crisp 4x-supersampled Liquid-Glass AI brand medallion (RGBA)."""
    import math
    from PIL import Image, ImageDraw

    sz = max(18, int(round(size_px)))
    cache_key = (brand, sz, color_key)
    if cache_key in _AI_BRAND_BADGE_CACHE:
        return _AI_BRAND_BADGE_CACHE[cache_key]

    ss = 4
    S = sz * ss
    cx = cy = S * 0.5
    pad = int(S * 0.05)
    rad = int(S * 0.28)

    themes = {
        "chatgpt": ((9, 52, 43, 232), (16, 185, 129, 230), (110, 231, 183, 190)),
        "gemini":  ((15, 29, 72, 232), (96, 165, 250, 235), (167, 139, 250, 200)),
        "claude":  ((58, 28, 17, 232), (226, 126, 88, 235), (253, 186, 154, 195)),
        "grok":    ((16, 20, 32, 238), (214, 224, 240, 225), (148, 163, 184, 180)),
    }
    bg_col, rim_tl, rim_br = themes.get(brand, ((18, 26, 44, 225), (148, 163, 184, 200), (100, 116, 139, 140)))
    if color_key == "amber":
        rim_tl = (255, 214, 10, 235)
        rim_br = (245, 158, 11, 180)
    elif color_key == "red":
        bg_col = (bg_col[0] // 2 + 8, bg_col[1] // 2 + 8, bg_col[2] // 2 + 12, 180)
        rim_tl = (148, 163, 184, 120)

    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Squircle glass body + subtle top sheen + glowing rim
    d.rounded_rectangle((pad, pad, S - pad - 1, S - pad - 1), radius=rad, fill=bg_col)
    d.rounded_rectangle(
        (pad + ss, pad + ss, S - pad - ss - 1, int(S * 0.52)),
        radius=max(2, rad - ss),
        fill=(255, 255, 255, 26),
    )
    d.rounded_rectangle(
        (pad, pad, S - pad - 1, S - pad - 1),
        radius=rad,
        outline=rim_tl,
        width=max(2, int(ss * 1.15)),
    )

    # Vector brand glyphs drawn mathematically at 4x resolution
    if brand == "chatgpt":
        # OpenAI 6-petal interlocking hexagonal blossom
        sw = max(3, int(S * 0.068))
        r_orb = S * 0.175
        r_pet = S * 0.155
        white = (245, 255, 252, 250) if color_key != "red" else (180, 195, 210, 185)
        for k in range(6):
            ang = math.radians(k * 60.0 - 30.0)
            px = cx + r_orb * math.cos(ang)
            py = cy + r_orb * math.sin(ang)
            bbox = (px - r_pet, py - r_pet, px + r_pet, py + r_pet)
            start_deg = (k * 60.0 - 155.0) % 360.0
            end_deg = (start_deg + 215.0) % 360.0
            d.arc(bbox, start=start_deg, end=end_deg, fill=white, width=sw)
        # Crisp hollow hex core mask
        hex_r = S * 0.095
        hex_pts = [
            (cx + hex_r * math.cos(math.radians(k * 60.0)), cy + hex_r * math.sin(math.radians(k * 60.0)))
            for k in range(6)
        ]
        d.polygon(hex_pts, fill=bg_col, outline=white)

    elif brand == "gemini":
        # Google Gemini exact 4-point concave astroid sparkle with cyan->blue->violet gradient
        R = S * 0.345
        star_mask = Image.new("L", (S, S), 0)
        mpx = star_mask.load()
        x0, x1 = max(0, int(cx - R - 2)), min(S, int(cx + R + 3))
        y0, y1 = max(0, int(cy - R - 2)), min(S, int(cy + R + 3))
        for yy in range(y0, y1):
            dy = abs(yy - cy) / R
            if dy > 1.0:
                continue
            dy_p = dy ** 0.62
            for xx in range(x0, x1):
                dx = abs(xx - cx) / R
                if dx > 1.0:
                    continue
                val = (dx ** 0.62) + dy_p
                if val <= 1.0:
                    mpx[xx, yy] = 255
                elif val < 1.06:
                    mpx[xx, yy] = int(255 * (1.06 - val) / 0.06)
        grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
        gpx = grad.load()
        for yy in range(y0, y1):
            for xx in range(x0, x1):
                if mpx[xx, yy] == 0:
                    continue
                t = ((xx - x0) + (yy - y0)) / max(1.0, (x1 - x0) + (y1 - y0))
                if t < 0.5:
                    k = t * 2.0
                    c = (int(56 + (96 - 56) * k), int(218 + (165 - 218) * k), int(252 + (250 - 252) * k), 255)
                else:
                    k = (t - 0.5) * 2.0
                    c = (int(96 + (192 - 96) * k), int(165 + (132 - 165) * k), int(250 + (252 - 250) * k), 255)
                gpx[xx, yy] = c
        grad.putalpha(star_mask)
        img = Image.alpha_composite(img, grad)

    elif brand == "claude":
        # Anthropic Claude 12-ray organic warm terracotta-cream starburst
        ray_col = (248, 178, 148, 252) if color_key != "red" else (190, 175, 170, 190)
        core_col = (255, 224, 208, 255)
        ray_lens = (0.35, 0.27, 0.34, 0.28, 0.36, 0.26, 0.34, 0.29, 0.35, 0.27, 0.33, 0.28)
        sw = max(3, int(S * 0.064))
        for k, rl in enumerate(ray_lens):
            ang = math.radians(k * 30.0 - 82.0)
            x_in = cx + S * 0.065 * math.cos(ang)
            y_in = cy + S * 0.065 * math.sin(ang)
            x_out = cx + S * rl * math.cos(ang)
            y_out = cy + S * rl * math.sin(ang)
            d.line((x_in, y_in, x_out, y_out), fill=ray_col, width=sw)
            er = sw * 0.48
            d.ellipse((x_out - er, y_out - er, x_out + er, y_out + er), fill=ray_col)
        cr = S * 0.088
        d.ellipse((cx - cr, cy - cr, cx + cr, cy + cr), fill=core_col)

    elif brand == "grok":
        # xAI Grok orbital ring + bold diagonal slash
        white = (248, 250, 252, 252) if color_key != "red" else (175, 185, 200, 185)
        sw = max(4, int(S * 0.088))
        r_ring = S * 0.245
        d.arc((cx - r_ring, cy - r_ring, cx + r_ring, cy + r_ring), start=35, end=310, fill=white, width=sw)
        # Bold sweeping slash cutting through the ring (bottom-left to top-right)
        sx0, sy0 = cx - S * 0.27, cy + S * 0.27
        sx1, sy1 = cx + S * 0.29, cy - S * 0.29
        d.line((sx0, sy0, sx1, sy1), fill=white, width=max(4, int(S * 0.092)))
        # Subtle orbital accent dot
        ax, ay = cx + S * 0.16, cy + S * 0.16
        ar = S * 0.048
        d.ellipse((ax - ar, ay - ar, ax + ar, ay + ar), fill=(56, 189, 248, 245))

    out = img.resize((sz, sz), Image.Resampling.LANCZOS)
    if len(_AI_BRAND_BADGE_CACHE) > 64:
        _AI_BRAND_BADGE_CACHE.clear()
    _AI_BRAND_BADGE_CACHE[cache_key] = out
    return out


def _composite_ai_brand_badge(dst, cx, cy, size_px, brand, color_key="green"):
    if not brand:
        return
    badge = _render_ai_brand_badge(brand, size_px, color_key)
    x0 = int(round(cx - badge.width * 0.5))
    y0 = int(round(cy - badge.height * 0.5))
    if x0 >= 0 and y0 >= 0 and x0 + badge.width <= dst.width and y0 + badge.height <= dst.height:
        dst.alpha_composite(badge, (x0, y0))


def _aa_rounded_mask(w, h, radius, ss=2):
    """2× 超采样抗锯齿圆角蒙版，呈现 Apple 连续光滑圆角质感。"""
    from PIL import Image, ImageDraw
    w, h = max(2, int(round(w))), max(2, int(round(h)))
    r = max(1, min(int(round(radius)), w // 2, h // 2))
    m = Image.new("L", (w * ss, h * ss), 0)
    d = ImageDraw.Draw(m)
    d.rounded_rectangle((0, 0, w * ss - 1, h * ss - 1), radius=r * ss, fill=255)
    return m.resize((w, h), Image.Resampling.LANCZOS)


def _aa_ring_mask(w, h, radius, stroke_w, ss=2):
    """2× 超采样抗锯齿圆角描边蒙版。"""
    from PIL import Image, ImageDraw
    w, h = max(2, int(round(w))), max(2, int(round(h)))
    r = max(1, min(int(round(radius)), w // 2, h // 2))
    sw = max(1, int(round(stroke_w * ss)))
    m = Image.new("L", (w * ss, h * ss), 0)
    d = ImageDraw.Draw(m)
    d.rounded_rectangle((0, 0, w * ss - 1, h * ss - 1), radius=r * ss, outline=255, width=sw)
    return m.resize((w, h), Image.Resampling.LANCZOS)


def _make_diagonal_gradient(w, h, c_tl, c_mid, c_br):
    """生成 135° 对角线光学高光渐变（Apple Liquid Glass 镜面折光描边核心）。"""
    from PIL import Image
    gw, gh = 56, max(14, min(56, int(round(56 * h / max(1, w)))))
    g = Image.new("RGBA", (gw, gh))
    px = g.load()
    for y in range(gh):
        ny = y / max(1, gh - 1)
        for x in range(gw):
            nx = x / max(1, gw - 1)
            t = 0.56 * nx + 0.44 * ny
            if t < 0.52:
                k = 1.0 - (1.0 - t / 0.52) ** 1.75
                col = tuple(int(c_tl[i] + (c_mid[i] - c_tl[i]) * k) for i in range(4))
            else:
                k = ((t - 0.52) / 0.48) ** 1.35
                col = tuple(int(c_mid[i] + (c_br[i] - c_mid[i]) * k) for i in range(4))
            px[x, y] = col
    return g.resize((max(2, w), max(2, h)), Image.Resampling.BILINEAR)


def _make_vertical_tint(w, h, c_top, c_mid, c_bot):
    """生成自上而下的暗曜石液态玻璃体积透光渐变。"""
    from PIL import Image
    gh = max(8, min(48, h))
    strip = Image.new("RGBA", (1, gh))
    px = strip.load()
    for y in range(gh):
        t = y / max(1, gh - 1)
        if t < 0.42:
            k = t / 0.42
            col = tuple(int(c_top[i] + (c_mid[i] - c_top[i]) * k) for i in range(4))
        else:
            k = (t - 0.42) / 0.58
            col = tuple(int(c_mid[i] + (c_bot[i] - c_mid[i]) * k) for i in range(4))
        px[0, y] = col
    return strip.resize((max(2, w), max(2, h)), Image.Resampling.BILINEAR)


def _composite_soft_shadow(dst, bbox, radius, alpha=130, blur=14, dy=6, color=(1, 3, 10)):
    """半分辨率高斯模糊柔和空间投影（视觉完全平滑，速度提升 4 倍）。"""
    from PIL import Image, ImageDraw, ImageFilter
    x0, y0, x1, y1 = [int(round(v)) for v in bbox]
    w, h = x1 - x0, y1 - y0
    if w < 4 or h < 4 or alpha <= 0 or blur <= 0:
        return
    W, H = dst.size
    pad = blur * 2 + abs(dy) + 4
    sw, sh = w + pad * 2, h + pad * 2
    hw, hh = max(4, sw // 2), max(4, sh // 2)
    sh_img = Image.new("RGBA", (hw, hh), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sh_img)
    sd.rounded_rectangle(
        (pad // 2, (pad + dy) // 2, (pad + w) // 2, (pad + h + dy) // 2),
        radius=max(1, int(radius // 2)), fill=(color[0], color[1], color[2], alpha),
    )
    sh_img = sh_img.filter(ImageFilter.GaussianBlur(radius=max(1, blur / 2.0)))
    sh_img = sh_img.resize((sw, sh), Image.Resampling.BILINEAR)
    sx, sy = x0 - pad, y0 - pad
    cx0, cy0 = max(0, sx), max(0, sy)
    cx1, cy1 = min(W, sx + sw), min(H, sy + sh)
    if cx1 > cx0 and cy1 > cy0:
        dst.alpha_composite(sh_img.crop((cx0 - sx, cy0 - sy, cx1 - sx, cy1 - sy)), (cx0, cy0))


def _composite_radial_glow(dst, cx, cy, radius, rgba):
    """合成柔和的高斯发光光晕（用于 Apple 呼吸状态灯背后的真实光学辉光）。"""
    from PIL import Image, ImageDraw, ImageFilter
    cx, cy, r = int(round(cx)), int(round(cy)), max(6, int(round(radius)))
    size = r * 4
    hs = max(8, size // 2)
    g = Image.new("RGBA", (hs, hs), (0, 0, 0, 0))
    ImageDraw.Draw(g).ellipse((hs // 4, hs // 4, hs * 3 // 4, hs * 3 // 4), fill=rgba)
    g = g.filter(ImageFilter.GaussianBlur(radius=max(2, hs / 7.5))).resize((size, size), Image.Resampling.BILINEAR)
    x0, y0 = cx - size // 2, cy - size // 2
    W, H = dst.size
    cx0, cy0 = max(0, x0), max(0, y0)
    cx1, cy1 = min(W, x0 + size), min(H, y0 + size)
    if cx1 > cx0 and cy1 > cy0:
        dst.alpha_composite(g.crop((cx0 - x0, cy0 - y0, cx1 - x0, cy1 - y0)), (cx0, cy0))


def _composite_liquid_glass(
    dst, bg_frost, bbox, radius,
    body_dark=(8, 12, 22, 122),
    top_tint=(255, 255, 255, 28), mid_tint=(255, 255, 255, 5), bot_tint=(255, 255, 255, 14),
    rim_tl=(255, 255, 255, 165), rim_mid=(255, 255, 255, 26), rim_br=(255, 255, 255, 72),
    stroke_w=1.4, shadow_alpha=125, shadow_blur=14, shadow_dy=6,
    accent_glow=None, refract_shift=3, top_glint=True,
):
    """合成深色模式 Apple Liquid Glass（暗曜石熏黑毛玻璃 + 真实高斯背景折射 + 顶部弧形反光 + 135° 珠光高光边）。"""
    from PIL import Image, ImageChops, ImageDraw, ImageFilter

    x0, y0, x1, y1 = [int(round(v)) for v in bbox]
    w, h = x1 - x0, y1 - y0
    if w < 4 or h < 4:
        return
    W, H = dst.size
    rad = max(2, min(int(round(radius)), w // 2, h // 2))

    # 1. 柔和悬浮空间投影
    if shadow_alpha > 0 and shadow_blur > 0:
        _composite_soft_shadow(dst, (x0, y0, x1, y1), rad, alpha=shadow_alpha, blur=shadow_blur, dy=shadow_dy)

    # 2. 真实模糊壁纸折射底（带微小透镜折射偏移）
    rx0 = max(0, min(bg_frost.width - w, x0 - refract_shift))
    ry0 = max(0, min(bg_frost.height - h, y0 - refract_shift))
    glass = bg_frost.crop((rx0, ry0, rx0 + w, ry0 + h)).convert("RGBA")

    # 3. Apple Dark Mode 暗曜石熏黑玻璃体（确保深邃高级质感与极高文字对比度！）
    if body_dark is not None and body_dark[3] > 0:
        dark_layer = Image.new("RGBA", (w, h), body_dark)
        glass = Image.alpha_composite(glass, dark_layer)

    # 4. 垂直液态玻璃体微透光层
    glass = Image.alpha_composite(glass, _make_vertical_tint(w, h, top_tint, mid_tint, bot_tint))

    # 可选内部状态折射光晕（如在线绿卡左侧轻柔翠绿内折射）
    if accent_glow is not None:
        ag_col, ag_side = accent_glow
        gw_s, gh_s = max(8, w // 2), max(8, h // 2)
        ag = Image.new("RGBA", (gw_s, gh_s), (0, 0, 0, 0))
        ad = ImageDraw.Draw(ag)
        if ag_side == "left":
            ad.ellipse((-gw_s * 0.06, -gh_s * 0.45, gw_s * 0.34, gh_s * 1.45), fill=ag_col)
        else:
            ad.ellipse((-gw_s * 0.1, -gh_s * 0.2, gw_s * 1.1, gh_s * 1.2), fill=ag_col)
        ag = ag.filter(ImageFilter.GaussianBlur(radius=max(4, gh_s // 2))).resize((w, h), Image.Resampling.BILINEAR)
        glass = Image.alpha_composite(glass, ag)

    # 5. Apple 顶部凸面弧形光泽反光（细腻克制，绝不发灰发白）
    if top_glint and h >= 22:
        gh = max(4, int(h * 0.28))
        glint = Image.new("RGBA", (max(4, w // 2), max(4, h // 2)), (0, 0, 0, 0))
        gd = ImageDraw.Draw(glint)
        gd.rounded_rectangle(
            (max(2, rad // 4), 1, max(3, w // 2 - max(2, rad // 4)), max(2, gh // 2)),
            radius=max(1, rad // 4), fill=(255, 255, 255, 20),
        )
        glint = glint.filter(ImageFilter.GaussianBlur(radius=max(1.5, gh / 5.0))).resize((w, h), Image.Resampling.BILINEAR)
        glass = Image.alpha_composite(glass, glint)

    # 6. 2× 超采样抗锯齿圆角蒙版
    mask = _aa_rounded_mask(w, h, rad, ss=2)
    glass.putalpha(mask)

    # 7. 135° 定向珠光镜面高光描边（Apple Liquid Glass 标志性折光质感）
    rim_mask = _aa_ring_mask(w, h, rad, stroke_w, ss=2)
    rim_grad = _make_diagonal_gradient(w, h, rim_tl, rim_mid, rim_br)
    rim_grad.putalpha(ImageChops.multiply(rim_grad.getchannel("A"), rim_mask))
    glass = Image.alpha_composite(glass, rim_grad)

    # 极细顶部内高光丝（增强玻璃边缘厚重晶莹感）
    if w > rad * 2 + 12 and h >= 24:
        hi = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        ins = max(5, int(rad * 0.72))
        ImageDraw.Draw(hi).line((ins, 2, w - ins, 2), fill=(255, 255, 255, min(115, int(rim_tl[3] * 0.65))), width=max(1, int(round(stroke_w * 0.65))))
        glass = Image.alpha_composite(glass, hi)

    cx0, cy0 = max(0, x0), max(0, y0)
    cx1, cy1 = min(W, x1), min(H, y1)
    if cx1 > cx0 and cy1 > cy0:
        dst.alpha_composite(glass.crop((cx0 - x0, cy0 - y0, cx1 - x0, cy1 - y0)), (cx0, cy0))


def _composite_glass_orb(dst, bg_frost, cx, cy, r, online_cnt, stroke_w=1.8):
    """合成左侧悬浮 Apple 暗曜石球形液态玻璃供电核心容器。"""
    from PIL import Image, ImageChops, ImageDraw, ImageFilter

    cx, cy, r = int(round(cx)), int(round(cy)), max(12, int(round(r)))
    size = r * 2
    x0, y0 = cx - r, cy - r
    W, H = dst.size

    # 柔和悬浮投影 + 微微青碧环境光晕
    _composite_soft_shadow(dst, (x0, y0, x0 + size, y0 + size), r, alpha=145, blur=max(10, r // 3), dy=max(4, r // 10))
    if online_cnt > 0:
        _composite_radial_glow(dst, cx, cy, r * 1.15, (48, 209, 88, 36))

    rx0 = max(0, min(bg_frost.width - size, x0 - 4))
    ry0 = max(0, min(bg_frost.height - size, y0 - 4))
    orb = bg_frost.crop((rx0, ry0, rx0 + size, ry0 + size)).convert("RGBA")
    orb = Image.alpha_composite(orb, Image.new("RGBA", (size, size), (8, 14, 26, 138)))
    orb = Image.alpha_composite(orb, _make_vertical_tint(size, size, (255, 255, 255, 36), (255, 255, 255, 6), (94, 234, 212, 26)))

    # 顶部球面弧形光泽月牙
    cres = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(cres).ellipse((int(size * 0.16), int(size * 0.07), int(size * 0.84), int(size * 0.38)), fill=(255, 255, 255, 34))
    cres = cres.filter(ImageFilter.GaussianBlur(radius=max(3, r // 7)))
    orb = Image.alpha_composite(orb, cres)

    ss = 2
    m = Image.new("L", (size * ss, size * ss), 0)
    ImageDraw.Draw(m).ellipse((0, 0, size * ss - 1, size * ss - 1), fill=255)
    orb.putalpha(m.resize((size, size), Image.Resampling.LANCZOS))

    rm = Image.new("L", (size * ss, size * ss), 0)
    ImageDraw.Draw(rm).ellipse((0, 0, size * ss - 1, size * ss - 1), outline=255, width=max(2, int(round(stroke_w * ss))))
    rm = rm.resize((size, size), Image.Resampling.LANCZOS)
    rg = _make_diagonal_gradient(size, size, (255, 255, 255, 210), (255, 255, 255, 30), (110, 235, 215, 115))
    rg.putalpha(ImageChops.multiply(rg.getchannel("A"), rm))
    orb = Image.alpha_composite(orb, rg)

    cx0, cy0 = max(0, x0), max(0, y0)
    cx1, cy1 = min(W, x0 + size), min(H, y0 + size)
    if cx1 > cx0 and cy1 > cy0:
        dst.alpha_composite(orb.crop((cx0 - x0, cy0 - y0, cx1 - x0, cy1 - y0)), (cx0, cy0))


def _composite_glass_fuse(dst, bg_frost, f_x0, f_x1, ry, tube_h, cap_h, color_key, stroke_w=1.3):
    """合成 3D 实验室级硼硅石英玻璃熔断管 + 精密车削拉丝钛金属端盖（含曲面镜面高光、内套圈与焦散折射）。"""
    from PIL import Image, ImageChops, ImageDraw, ImageEnhance, ImageFilter

    W, H = dst.size
    x0, x1 = int(round(f_x0)), int(round(f_x1))
    fw = max(28, x1 - x0)
    th = max(16, int(round(tube_h)))
    ch = max(20, int(round(cap_h)))
    cap_w = max(10, int(round(fw * 0.165)))
    tx0, tx1 = x0 + cap_w - 2, x1 - cap_w + 2
    tw = max(12, tx1 - tx0)
    ty0, ty1 = int(round(ry - th / 2)), int(round(ry + th / 2))
    cy0, cy1 = int(round(ry - ch / 2)), int(round(ry + ch / 2))
    th = max(14, ty1 - ty0)
    ch = max(18, cy1 - cy0)

    # 1. 柔和悬浮阴影 + 状态色光学辉光（仅在线/预警时点亮，离线保持深邃克制）
    _composite_soft_shadow(dst, (x0, cy0, x1, cy1), max(4, ch // 4), alpha=132, blur=max(6, ch // 3), dy=4)
    if color_key == "green":
        _composite_radial_glow(dst, (x0 + x1) * 0.5, ry, fw * 0.44, (42, 224, 152, 54))
        _composite_radial_glow(dst, (x0 + x1) * 0.5, ry, ch * 0.95, (56, 210, 255, 42))
    elif color_key == "amber":
        _composite_radial_glow(dst, (x0 + x1) * 0.5, ry, fw * 0.40, (255, 178, 18, 48))

    # 2. 中间 3D 圆柱硼硅石英玻璃腔（透明星空折射底 + 圆柱上下曲率明暗 + 双层镜面反射）
    bx0, by0 = max(0, min(W - 1, tx0)), max(0, min(H - 1, ty0))
    bx1, by1 = max(bx0 + 1, min(W, tx1)), max(by0 + 1, min(H, ty1))
    refract = bg_frost.crop((bx0, by0, bx1, by1)).convert("RGBA")
    if refract.size != (tw, th):
        refract = refract.resize((tw, th), Image.Resampling.BILINEAR)
    refract = ImageEnhance.Brightness(refract).enhance(1.14 if color_key == "green" else 0.94)

    # 圆柱曲率垂直光学层：上下玻璃壁深邃折射、中心通透微亮
    cyl = Image.new("RGBA", (1, th))
    cpx = cyl.load()
    for y in range(th):
        t = y / max(1, th - 1)
        if color_key == "green":
            if t < 0.16:
                a = int(175 - (t / 0.16) * 75)
                cpx[0, y] = (8, 32, 38, a)
            elif t < 0.50:
                k = (t - 0.16) / 0.34
                cpx[0, y] = (14, int(52 + 46 * k), int(64 + 54 * k), int(96 - 18 * k))
            elif t < 0.84:
                k = (t - 0.50) / 0.34
                cpx[0, y] = (10, int(98 - 54 * k), int(118 - 66 * k), int(78 + 38 * k))
            else:
                k = (t - 0.84) / 0.16
                cpx[0, y] = (52, 210, 198, int(95 + 48 * (1.0 - abs(k - 0.35))))
        elif color_key == "amber":
            if t < 0.18:
                cpx[0, y] = (34, 20, 6, 178)
            elif t < 0.82:
                k = 1.0 - abs((t - 0.5) * 2.0)
                cpx[0, y] = (64, int(36 + 26 * k), 8, int(138 - 32 * k))
            else:
                cpx[0, y] = (185, 130, 36, 108)
        else:
            if t < 0.16:
                cpx[0, y] = (6, 10, 20, 188)
            elif t < 0.84:
                k = 1.0 - abs((t - 0.5) * 2.0)
                cpx[0, y] = (10, 16, 30, int(156 - 48 * k))
            else:
                cpx[0, y] = (110, 138, 172, 82)
    tube_surf = Image.alpha_composite(refract, cyl.resize((tw, th), Image.Resampling.BILINEAR))

    # 上方曲面镜面反光主光带（收尖两端 + 柔和羽化）
    glare = Image.new("RGBA", (tw, th), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glare)
    gy0 = max(2, int(th * 0.15))
    gh = max(2, int(th * 0.17))
    g_alpha = 158 if color_key == "green" else (112 if color_key == "amber" else 76)
    gd.rounded_rectangle((6, gy0, tw - 6, gy0 + gh), radius=max(1, gh // 2), fill=(242, 252, 255, g_alpha))
    # 底部细微玻璃焦散回光带
    by_c = min(th - 3, int(th * 0.80))
    ch_c = max(1, int(th * 0.10))
    c_col = (145, 255, 232, 92) if color_key == "green" else ((255, 224, 140, 74) if color_key == "amber" else (180, 208, 240, 48))
    gd.rounded_rectangle((8, by_c, tw - 8, by_c + ch_c), radius=max(1, ch_c // 2), fill=c_col)
    glare = glare.filter(ImageFilter.GaussianBlur(radius=1.0))
    tube_surf = Image.alpha_composite(tube_surf, glare)

    # 极细 1px 顶部菲涅尔高光线 + 左右内套圈暗影（石英管插入金属端盖的真实结构缝）
    detail_ov = Image.new("RGBA", (tw, th), (0, 0, 0, 0))
    dd = ImageDraw.Draw(detail_ov)
    dd.line((8, max(1, int(th * 0.11)), tw - 8, max(1, int(th * 0.11))),
            fill=(255, 255, 255, 195 if color_key == "green" else 110), width=1)
    collar = max(3, int(tw * 0.055))
    dd.rectangle((0, 0, collar, th), fill=(4, 8, 16, 138))
    dd.rectangle((tw - collar, 0, tw, th), fill=(4, 8, 16, 138))
    rim_c = (210, 248, 255, 135) if color_key == "green" else (165, 188, 214, 72)
    dd.line((collar, 2, collar, th - 2), fill=rim_c, width=1)
    dd.line((tw - collar - 1, 2, tw - collar - 1, th - 2), fill=rim_c, width=1)
    tube_surf = Image.alpha_composite(tube_surf, detail_ov)

    # 石英玻璃外缘抗锯齿圆角与 135° 珠光描边
    tr = max(2, int(th * 0.14))
    tmask = _aa_rounded_mask(tw, th, tr, ss=2)
    tube_surf.putalpha(ImageChops.multiply(tube_surf.getchannel("A"), tmask))
    trm = _aa_ring_mask(tw, th, tr, max(1.0, stroke_w * 0.95), ss=2)
    if color_key == "green":
        trg = _make_diagonal_gradient(tw, th, (235, 255, 250, 230), (110, 230, 215, 72), (130, 248, 232, 162))
    elif color_key == "amber":
        trg = _make_diagonal_gradient(tw, th, (255, 244, 200, 210), (245, 175, 45, 72), (255, 212, 115, 138))
    else:
        trg = _make_diagonal_gradient(tw, th, (225, 238, 255, 148), (150, 175, 205, 34), (175, 202, 232, 82))
    trg.putalpha(ImageChops.multiply(trg.getchannel("A"), trm))
    tube_surf = Image.alpha_composite(tube_surf, trg)
    dst.alpha_composite(tube_surf, (tx0, ty0))

    # 3. 左右精密车削拉丝钛金属圆柱端盖（5段金属圆柱高光 + 车削凹槽 + 抗锯齿倒角）
    cap_r = max(3, min(int(cap_w * 0.30), int(ch * 0.18)))
    if color_key == "green":
        stops = [
            (0.00, (148, 170, 194, 252)),
            (0.22, (252, 255, 255, 255)),
            (0.42, (186, 206, 224, 252)),
            (0.76, (72, 92, 114, 252)),
            (1.00, (132, 162, 186, 252)),
        ]
        edge_tl, edge_br = (255, 255, 255, 225), (140, 235, 228, 145)
    elif color_key == "amber":
        stops = [
            (0.00, (176, 132, 58, 250)),
            (0.22, (255, 236, 184, 255)),
            (0.45, (198, 146, 62, 250)),
            (0.78, (88, 56, 16, 250)),
            (1.00, (158, 114, 48, 250)),
        ]
        edge_tl, edge_br = (255, 240, 195, 205), (255, 192, 72, 125)
    else:
        stops = [
            (0.00, (62, 74, 94, 248)),
            (0.22, (142, 158, 182, 252)),
            (0.44, (78, 92, 114, 248)),
            (0.78, (28, 36, 50, 250)),
            (1.00, (66, 80, 102, 248)),
        ]
        edge_tl, edge_br = (220, 234, 252, 132), (125, 148, 178, 72)

    cap_grad = Image.new("RGBA", (1, ch))
    gpx = cap_grad.load()
    for y in range(ch):
        t = y / max(1, ch - 1)
        col = stops[-1][1]
        for idx in range(len(stops) - 1):
            t0, c0 = stops[idx]
            t1, c1 = stops[idx + 1]
            if t0 <= t <= t1:
                k = (t - t0) / max(1e-6, t1 - t0)
                col = tuple(int(c0[j] + (c1[j] - c0[j]) * k) for j in range(4))
                break
        gpx[0, y] = col

    def _build_cap(is_left):
        surf = cap_grad.resize((cap_w, ch), Image.Resampling.BILINEAR)
        # 精密车削肩部微凹槽（左盖靠右肩，右盖靠左肩）
        ov = Image.new("RGBA", (cap_w, ch), (0, 0, 0, 0))
        od = ImageDraw.Draw(ov)
        gx = cap_w - 4 if is_left else 3
        od.line((gx, 3, gx, ch - 4), fill=(12, 18, 28, 145), width=1)
        hx = gx - 1 if is_left else gx + 1
        od.line((hx, 3, hx, ch - 4), fill=(255, 255, 255, 118 if color_key == "green" else 68), width=1)
        surf = Image.alpha_composite(surf, ov)
        cmask = _aa_rounded_mask(cap_w, ch, cap_r, ss=2)
        surf.putalpha(ImageChops.multiply(surf.getchannel("A"), cmask))
        ring_mask = _aa_ring_mask(cap_w, ch, cap_r, max(1.0, stroke_w * 0.85), ss=2)
        crg = _make_diagonal_gradient(cap_w, ch, edge_tl, (255, 255, 255, 36), edge_br)
        crg.putalpha(ImageChops.multiply(crg.getchannel("A"), ring_mask))
        return Image.alpha_composite(surf, crg)

    dst.alpha_composite(_build_cap(True), (x0, cy0))
    dst.alpha_composite(_build_cap(False), (x1 - cap_w, cy0))


def _render_cryo_nebula_image(width, height):
    """兼容旧函数名：返回 Apple 深色曜石丝绸极光壁纸。"""
    return _render_apple_wallpaper(width, height)

def tray_icon_size(fallback=32):
    """通知区域小图标的标准边长（本机 216 DPI 下为 36）；取不到用 32。"""
    import ctypes
    try:
        size = int(ctypes.windll.user32.GetSystemMetrics(49))  # SM_CXSMICON
        if size >= 16:
            return size
    except (AttributeError, OSError, TypeError):
        pass
    return fallback


def _unavailable_view(reason="显示数据缺失或契约不符"):
    return {
        "observer": {"ok": False, "label": reason, "last_poll": "未知", "sequence": None},
        "tooltip": "五套保险丝 | 更新 未知 | A红 B红 C红 D红 E红",
        "rows": [
            {"id": id_, "name": name, "node": "未确认", "color": "red", "headline": "状态不可确认",
             "heartbeat": "未知", "dns": "未确认", "uptime": "未知", "pid": "未知", "detail": reason, "checked_time": "未知"}
            for id_, name in zip(ROW_IDS, ROW_NAMES)
        ],
    }


def normalize_view(raw):
    """Whitelist model fields; malformed display data is never green by default."""
    if not isinstance(raw, dict):
        return _unavailable_view()
    observer, rows, tooltip = raw.get("observer"), raw.get("rows"), raw.get("tooltip")
    if not isinstance(observer, dict) or not isinstance(tooltip, str) or not tooltip:
        return _unavailable_view()
    if (type(observer.get("ok")) is not bool
            or not all(isinstance(observer.get(field), str) and observer[field] for field in ("label", "last_poll"))
            or "sequence" not in observer
            or (observer["sequence"] is not None and type(observer["sequence"]) is not int)):
        return _unavailable_view()
    if (not isinstance(rows, list) or len(rows) != len(ROW_IDS)
            or any(not isinstance(row, dict) for row in rows)
            or [row.get("id") for row in rows] != list(ROW_IDS)):
        return _unavailable_view()
    clean = {
        "observer": {key: observer[key] for key in ("ok", "label", "last_poll", "sequence")},
        "tooltip": tooltip,
        "rows": [],
    }
    for index, row in enumerate(rows):
        if (not isinstance(row.get("color"), str) or row["color"] not in COLORS
                or any(not isinstance(row.get(field), str) or not row[field] for field in ROW_FIELDS)):
            clean["rows"].append(_unavailable_view("该行显示数据缺失或契约不符")["rows"][index])
        else:
            display_row = {key: row[key] for key in ROW_FIELDS}
            for key in ("approved_node", "gate"):
                if isinstance(row.get(key), str) and row[key]:
                    display_row[key] = row[key]
            clean["rows"].append(display_row)
    return clean


_normalize_primary_view = normalize_view


EXTENSION_NAMES = ("antigravity-la-display/1", "antigravity-multi-display/2")


def normalize_view(raw):
    # Additional observer display only; primary six contract/default stay unchanged.
    if not isinstance(raw, dict) or raw.get("extension") not in EXTENSION_NAMES:
        return _normalize_primary_view(raw)
    from observer_extensions import la_view, h_view, EXPECTED
    rows = raw.get("rows")
    primary = {**raw, "rows": rows[:6] if isinstance(rows, list) else None}
    clean = _normalize_primary_view(primary)
    count = len(rows) - 6 if isinstance(rows, list) and 6 <= len(rows) <= 8 else 0
    if raw.get("extension") == "antigravity-la-display/1":
        count = min(count, 1)
    fallbacks = (la_view, h_view)
    clean["extension"] = raw.get("extension")
    for index in range(count):
        ident, name, _text, _fail = EXPECTED[index]
        extra = rows[6 + index] if isinstance(rows[6 + index], dict) else {}
        if (extra.get("id") != ident or extra.get("name") != name
                or not isinstance(extra.get("color"), str) or extra["color"] not in COLORS
                or any(not isinstance(extra.get(k), str) or not extra[k] for k in (*ROW_FIELDS, "approved_node", "gate"))
                or extra.get("gate") not in ("open", "closed", "unknown")
                or not isinstance(extra.get("detail"), str) or not extra["detail"]):
            extra = fallbacks[index](None, False, 0.)
        clean["rows"].append({k: extra[k] for k in (*ROW_FIELDS, "approved_node", "gate")})
    return clean


def _extension_make_view(document, now=None, stagnant_seconds=0.0):
    from observer_extensions import make_view
    return make_view(document, now=now, stagnant_seconds=stagnant_seconds)


def compose_tooltip(view):
    """Always retain last collection time and A/B/C/D colors within Win32 limits."""
    view = normalize_view(view)
    states = " ".join(letter + COLOR_WORDS[row["color"]] for letter, row in zip("ABCDEFGH", view["rows"]))
    demo = "DEMO " if "DEMO" in view["observer"]["label"] or "DEMO" in view["tooltip"] else ""
    title = {6: "六路保险丝", 7: "六路+LA只读", 8: "六路+G/H只读"}.get(len(view["rows"]), "六路保险丝") if view["observer"]["ok"] else "采集失联/过期"
    return f"{demo}{title} | 更新 {view['observer']['last_poll'][:32]} | {states}"[:127]


class SequenceClock:
    """Elapsed monotonic time since a strictly advancing validated sequence."""
    def __init__(self):
        self._last_sequence = None
        self._last_change = None

    def elapsed(self, monotonic_now):
        if self._last_change is None:
            self._last_change = monotonic_now
        return max(0.0, monotonic_now - self._last_change)

    def observe(self, sequence, monotonic_now):
        elapsed = self.elapsed(monotonic_now)
        if type(sequence) is int and (self._last_sequence is None or sequence > self._last_sequence):
            self._last_sequence = sequence
            self._last_change = monotonic_now
            return 0.0
        return elapsed


def _parent_make_view(document, now=None, stagnant_seconds=0.0):
    # Imported at use time so import/constructor never reads state or starts Tk.
    try:
        from monitor_model import make_view
    except ModuleNotFoundError as error:
        if error.name != "monitor_model":
            raise
        parent = str(Path(__file__).resolve().parents[1])
        if parent not in sys.path:
            sys.path.insert(0, parent)
        from monitor_model import make_view
    return make_view(document, now=now, stagnant_seconds=stagnant_seconds)


class StateConsumer:
    """Read each tick afresh and send wall time + own stagnation to parent model."""
    def __init__(self, state_path, model=None):
        self.state_path = Path(state_path)
        self.model = model if model is not None else _parent_make_view
        self.clock = SequenceClock()

    def poll(self, now=None, monotonic_now=None):
        monotonic_now = time.monotonic() if monotonic_now is None else monotonic_now
        read_error = None
        try:
            with self.state_path.open("r", encoding="utf-8-sig") as handle:
                document = json.load(handle)
        except (OSError, ValueError, UnicodeError) as error:
            document = None
            read_error = f"状态文件读取失败：{type(error).__name__}"
        before = self.clock.elapsed(monotonic_now)
        try:
            raw = self.model(document, now=now, stagnant_seconds=before)
            observer = raw.get("observer", {}) if isinstance(raw, dict) else {}
            sequence = observer.get("sequence") if isinstance(observer, dict) else None
            after = self.clock.observe(sequence if read_error is None else None, monotonic_now)
            if after != before:
                raw = self.model(document, now=now, stagnant_seconds=after)
        except Exception as error:
            return _unavailable_view(f"状态模型不可用：{type(error).__name__}")
        if read_error:
            return _unavailable_view(read_error)
        return normalize_view(raw)


class AdditionalStateConsumer(StateConsumer):
    """A missing/bad file/model must clear G as well, never leave its old pixels."""
    def __init__(self, state_path):
        super().__init__(state_path, model=_extension_make_view)

    def poll(self, now=None, monotonic_now=None):
        view = super().poll(now=now, monotonic_now=monotonic_now)
        if view.get("extension") in ("antigravity-la-display/1", "antigravity-multi-display/2") and len(view["rows"]) in (7, 8):
            return view
        from observer_extensions import la_view, h_view
        return normalize_view({**view, "extension": "antigravity-multi-display/2",
            "rows": view["rows"] + [la_view(None, False, 0.), h_view(None, False, 0.)], "tooltip": view["tooltip"] + " G红 H红"})


def _draw_eight_pips(colors, size, background, frame):
    """Two columns of four dots; a frame pulse never changes a dot's color."""
    from PIL import Image, ImageDraw
    scale = size * 4
    image = Image.new("RGBA", (scale, scale), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    inset = round(scale * .022)
    draw.rounded_rectangle((inset, inset, scale - 1 - inset, scale - 1 - inset),
                           radius=round(scale * .17), fill=background, outline=frame,
                           width=max(1, round(scale * .025)))
    radius = round(scale * .090)
    for i, fill in enumerate((list(colors) + ["#f4f4f4"] * 8)[:8]):
        cx = round(scale * (.31, .69)[i % 2])
        cy = round(scale * (.155, .385, .615, .845)[i // 2])
        draw.ellipse((cx - radius, cy - radius, cx + radius, cy + radius),
                     fill=fill, outline="#f4f4f4", width=max(1, round(scale * .016)))
    return image.resize((size, size), Image.Resampling.BOX)


def draw_icon(view, size=32, pulse=False):
    rows = normalize_view(view)["rows"]
    return _draw_eight_pips((COLORS[row["color"]] for row in rows), size,
                            "#1c1e21", "#e4e5e8" if pulse else "#70747c")


def draw_brand_icon(size=256):
    """Static shortcut/window mark; pink pips indicate slots, never live health."""
    return _draw_eight_pips(["#e897a0"] * len(ROW_IDS), size, "#8d1730", "#f2d7da")


def create_hicon(image):
    """Create an owned Win32 icon from an in-memory DIB, with no .ico writes."""
    import ctypes
    from ctypes import wintypes
    import struct
    from PIL import Image
    size, height = image.size
    pixels = image.convert("RGBA").transpose(Image.Transpose.FLIP_TOP_BOTTOM).tobytes("raw", "BGRA")
    mask = bytes(((size + 31) // 32) * 4 * height)
    header = struct.pack("<IiiHHIIiiII", 40, size, height * 2, 1, 32, 0, len(pixels) + len(mask), 0, 0, 0, 0)
    data = header + pixels + mask
    buffer = ctypes.create_string_buffer(data)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    create = user32.CreateIconFromResourceEx
    create.argtypes = (ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD, ctypes.c_int, ctypes.c_int, wintypes.UINT)
    create.restype = wintypes.HANDLE
    handle = create(buffer, len(data), True, 0x00030000, size, height, 0)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return int(handle)


class Win32Tray:
    """Own hidden HWND and Shell_NotifyIcon; no global hook or Explorer changes."""
    MENU_ITEMS = ((1001, "显示面板"), (1002, "退出监控（不关闭保险丝）"))

    def __init__(self, on_show, on_exit, notify=None):
        import win32api
        import win32con
        import win32gui
        self.api, self.con, self.gui = win32api, win32con, win32gui
        self.on_show, self.on_exit = on_show, on_exit
        self.notify = notify if notify is not None else win32gui.Shell_NotifyIcon
        self.hwnd = 0
        self.hicon = 0
        self.registered = False
        self.taskbar_created = 0
        self.show_panel_message = 0
        self.callback_message = win32con.WM_APP + 37
        self.class_name = f"ProxyFuseMonitor.Tray.{os.getpid()}.{id(self):x}"
        self.instance = win32api.GetModuleHandle(None)
        self.class_registered = False
        self.tooltip = compose_tooltip(_unavailable_view())
        self.last_error = None
        # Evidence means Shell acknowledged this exact view, not just that an
        # HICON was drawn. A failed update never advances these fields.
        self.applied_colors = None
        self.applied_tooltip = None
        self.applied_at = None
        # 通知区域图标按本机标准小图标尺寸绘制；默认 32 逻辑像素。
        self.icon_size = 32

    def start(self, view):
        self.taskbar_created = self.gui.RegisterWindowMessage("TaskbarCreated")
        self.show_panel_message = self.gui.RegisterWindowMessage("ProxyFuseMonitor.ShowPanel.v1")
        wc = self.gui.WNDCLASS()
        wc.hInstance = self.instance
        wc.lpszClassName = self.class_name
        wc.lpfnWndProc = self._wndproc
        self.gui.RegisterClass(wc)
        self.class_registered = True
        self.hwnd = self.gui.CreateWindowEx(0, self.class_name, "ProxyFuseMonitor.Notify", 0,
                                            0, 0, 0, 0, 0, 0, self.instance, None)
        self.update(view)

    def _notify(self, command, data):
        try:
            result = self.notify(command, data)
            if result is False:
                self.last_error = "Shell_NotifyIcon 返回失败"
                return False
            self.last_error = None
            return True
        except Exception as error:
            self.last_error = f"Shell_NotifyIcon：{type(error).__name__}"
            return False

    def _register(self):
        flags = self.gui.NIF_ICON | self.gui.NIF_MESSAGE | self.gui.NIF_TIP
        data = (self.hwnd, 1, flags, self.callback_message, self.hicon, self.tooltip)
        self.registered = self._notify(self.gui.NIM_ADD, data)
        if not self.registered:
            # A failed MODIFY / a duplicate TaskbarCreated may leave the icon
            # alive in Explorer even though our local flag is false. ADD alone
            # then fails forever. MODIFY the same exact HWND/uID once; no
            # global Explorer restart, registry change or production action.
            self.registered = self._notify(self.gui.NIM_MODIFY, data)

    def update(self, view, pulse=False):
        view = normalize_view(view)
        icon = create_hicon(draw_icon(view, size=self.icon_size, pulse=pulse))
        old, old_tip = self.hicon, self.tooltip
        self.hicon, self.tooltip = icon, compose_tooltip(view)
        try:
            if self.registered:
                flags = self.gui.NIF_ICON | self.gui.NIF_TIP
                self.registered = self._notify(self.gui.NIM_MODIFY, (self.hwnd, 1, flags, self.callback_message, self.hicon, self.tooltip))
            if not self.registered:
                self._register()
            if self.registered:
                self.applied_colors = [row['color'] for row in view['rows']]
                self.applied_tooltip = self.tooltip
                self.applied_at = time.time()
        finally:
            if self.registered:
                if old:
                    self.gui.DestroyIcon(old)
            else:
                # Keep the last acknowledged handle until replacement works.
                # Failed publication is visible to the panel; never report a
                # newly drawn but unpublished icon as current Shell state.
                self.hicon, self.tooltip = old, old_tip
                self.gui.DestroyIcon(icon)

    def _dispatch_menu(self, command):
        if command == 1001:
            self.on_show()
        elif command == 1002:
            self.on_exit()

    def _show_menu(self):
        menu = self.gui.CreatePopupMenu()
        try:
            for command, label in self.MENU_ITEMS:
                self.gui.AppendMenu(menu, self.con.MF_STRING, command, label)
            self.gui.SetForegroundWindow(self.hwnd)
            x, y = self.gui.GetCursorPos()
            command = self.gui.TrackPopupMenu(menu, self.con.TPM_LEFTALIGN | self.con.TPM_RETURNCMD | self.con.TPM_NONOTIFY,
                                             x, y, 0, self.hwnd, None)
            self._dispatch_menu(command)
            self.gui.PostMessage(self.hwnd, self.con.WM_NULL, 0, 0)
        finally:
            self.gui.DestroyMenu(menu)

    def _wndproc(self, hwnd, message, wparam, lparam):
        if self.taskbar_created and message == self.taskbar_created:
            self.registered = False
            self._register()
            return 0
        if self.show_panel_message and message == self.show_panel_message:
            self.on_show()
            return 0
        if message == self.callback_message:
            if lparam in (self.con.WM_LBUTTONDBLCLK, self.con.WM_LBUTTONUP):
                self.on_show()
            elif lparam == self.con.WM_RBUTTONUP:
                self._show_menu()
            return 0
        if message == self.con.WM_DESTROY:
            return 0  # Never PostQuitMessage: this thread also owns Tk's event loop.
        return self.gui.DefWindowProc(hwnd, message, wparam, lparam)

    def close(self):
        if self.hwnd:
            self._notify(self.gui.NIM_DELETE, (self.hwnd, 1))
            if self.gui.IsWindow(self.hwnd):
                self.gui.DestroyWindow(self.hwnd)
            self.hwnd = 0
        self.registered = False
        if self.hicon:
            self.gui.DestroyIcon(self.hicon)
            self.hicon = 0
        if self.class_registered:
            self.gui.UnregisterClass(self.class_name, self.instance)
            self.class_registered = False


def _default_start_action(instance_id):
    # No import or action until a user click has passed the UI's DEMO guard.
    # No EXE fallback: import/action failures are unknown, never a bypass.
    from safe_launch import request_start
    return request_start(instance_id)


def _start_worker(action, instance_id, results):
    """Worker owns no app/widget reference; its only UI output is Queue.put."""
    try:
        result = action(instance_id)
        if (not isinstance(result, dict)
                or result.get("status") not in ("started", "already_running", "blocked", "unknown", "busy")
                or not isinstance(result.get("message"), str) or not result["message"].strip()):
            result = {"status": "unknown", "message": "安全入口回执不完整，未确认已启动"}
        else:
            result = {"status": result["status"], "message": result["message"]}
    except Exception as error:
        result = {"status": "unknown", "message": f"请求失败：{type(error).__name__}；未确认已启动"}
    results.put((instance_id, result))


class MonitorApp:
    """Public UI API; construction does not start Tk, read files or monitor."""
    def __init__(self, state_path, runtime_path=None, start_hidden=False, start_action=None,
                 details_action=None, logs_action=None, include_la=False, include_h=False):
        self.state_path = Path(state_path)
        self.runtime_path = Path(runtime_path) if runtime_path is not None else None
        if self.runtime_path is not None and os.path.normcase(str(self.runtime_path.resolve())) == os.path.normcase(str(self.state_path.resolve())):
            raise ValueError("runtime_path 不得覆盖只读 state_path")
        self.start_hidden = bool(start_hidden)
        self._start_action = start_action
        self._details_action = details_action
        self._logs_action = logs_action
        self._start_results = queue.Queue()
        self._start_busy = set()
        self._running_clients = set()
        self._last_client_scan = 0.0
        # DEMO stays forbidden if a later missing/invalid state loses its label.
        self._demo_mode = "DEMO" in str(state_path).upper()
        self.stop_event = threading.Event()
        self.show_requested = threading.Event()
        self.root = None
        self.tray = None
        self.include_la = include_la is True
        self.include_h = include_h is True
        self.extended = self.include_la or self.include_h
        extra_ids = (("antigravity_la",) if self.include_la else ()) + (("antigravity_h",) if self.include_h else ())
        extra_names = (("Slot G · App 2",) if self.include_la else ()) + (("Slot H · Host",) if self.include_h else ())
        self.row_ids = ROW_IDS + extra_ids
        self.row_names = ROW_NAMES + extra_names
        self.letters = "ABCDEFGH"[:len(self.row_ids)] if self.extended else "ABCDEF"
        self.consumer = AdditionalStateConsumer(self.state_path) if self.extended else StateConsumer(self.state_path)
        self.view = _extension_make_view(None) if self.extended else _unavailable_view("尚未读取状态")
        self.last_render = None
        self.runtime_error = None
        # DPI 适配状态：窗口建立后按所在显示器真实 DPI 计算，1.0 = 100% 缩放。
        self.ui_dpi = DPI_FALLBACK
        self.ui_scale = 1.0
        self.dpi_awareness = "未声明"
        self.show_maximized = False
        self.tray_icon_size = 32
        self.app_user_model_id = None
        self._window_hicons = ()
        self._anim_id = None
        self._anim_phase = 0.0
        self._header_fx = None
        self._bg_fx = None
        self._hub_fx = None
        self._row_colors = []
        self._display_order = None
        self._transit_map = {}
        self._bg_photos = []
        self._backdrop_img = None
        self._backdrop_frost = None
        self._backdrop_pill_frost = None
        self._scene_photo = None
        self._scene_cache_key = None
        self._layout_geo = None
        self._hit_regions = []
        self._hover_key = None
        self._hover_rect = None
        self._hub_bg_item = None
        self._canvas_bg_item = None
        self._header_bg_item = None

    def request_show(self):
        """Thread-safe; Tk is touched only by run()'s UI thread."""
        self.show_requested.set()

    def _font(self, role, weight=None):
        """字号用磅值，由 Tk 按显示器 DPI 换算成真实像素。

        磅值不乘 ui_scale：Tk 已经按 DPI 换算了（216 DPI 下 12pt ≈ 36 物理像素），
        再乘一次会变成 2.25 倍大字，卡片必然溢出。
        """
        size = max(1, int(BASE_PT[role]))
        return ("Microsoft YaHei UI", size) if weight is None else ("Microsoft YaHei UI", size, weight)

    def _px(self, logical):
        """逻辑像素 → 本显示器实际像素（Tk 的几何单位就是物理像素，必须自己换算）。"""
        return int(round(logical * self.ui_scale))

    def _build_window(self):
        import tkinter as tk
        from tkinter import ttk
        root = self.root
        root.title("AI保险丝")
        icon_path = Path(__file__).resolve().parents[1] / "monitor.ico"
        if icon_path.is_file():
            root.iconbitmap(default=str(icon_path))
        root.configure(bg=BG)

        self.ui_dpi = effective_dpi(root.winfo_id())
        self.ui_scale = max(1.0, self.ui_dpi / DPI_FALLBACK)
        self._transit_map = discover_transit_map(demo_mode=self._demo_mode)

        max_width = root.winfo_screenwidth() - self._px(80)
        max_height = root.winfo_screenheight() - self._px(96)
        width = min(self._px(BASE_WIDTH), max(self._px(BASE_MIN_WIDTH), max_width))
        height = min(self._px(BASE_HEIGHT), max(self._px(BASE_MIN_HEIGHT), max_height))
        self.show_maximized = width >= root.winfo_screenwidth() - 2
        root.geometry(f"{width}x{height}" + ("+0+0" if self.show_maximized else ""))
        root.minsize(min(self._px(BASE_MIN_WIDTH), width), min(self._px(BASE_MIN_HEIGHT), height))

        body = self._font("body")
        root.option_add("*Font", body)

        try:
            style = ttk.Style(root)
            style.theme_use("clam")
            style.configure(
                "Glass.Vertical.TScrollbar",
                troughcolor=BG, background="#1d273b", darkcolor="#111827",
                lightcolor="#334361", bordercolor=BG, arrowcolor="#8e9db5",
                gripcount=0, relief="flat", width=self._px(8),
            )
            style.map("Glass.Vertical.TScrollbar", background=[("active", "#4b5f85"), ("pressed", "#94a3b8")])
        except Exception:
            pass

        # 单一无缝全窗口 Apple Liquid Glass 舞台 Canvas（顶栏、A-H 胶囊、拓扑区、底部 Dock 全部悬浮于同一张壁纸上！）
        content = tk.Frame(root, bg=BG)
        content.pack(fill="both", expand=True)
        canvas = tk.Canvas(content, bg=BG, highlightthickness=0, bd=0)
        scrollbar = ttk.Scrollbar(content, orient="vertical", command=canvas.yview, style="Glass.Vertical.TScrollbar")
        canvas.pack(side="left", fill="both", expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        self._scrollbar = scrollbar
        self.canvas = canvas
        self.cards_frame = canvas
        self.header_canvas = canvas

        # 兼容外部属性引用的隐藏变量/占位标签（绝不占屏幕空间）
        self.observer_var = tk.StringVar(value="尚未读取状态")
        self.observer_label = tk.Label(root, textvariable=self.observer_var)
        self.status_var = tk.StringVar(value="等待刷新")
        self.status_label = tk.Label(root, textvariable=self.status_var)
        self.summary_labels = []

        self._stage_w = width
        self._stage_h = height
        self._row_h = self._px(68)
        self._top_hdr_h = self._px(100)
        self._row_colors = ["red"] * len(self.row_ids)
        self._display_order = list(range(len(self.row_ids)))
        self._init_liquid_glass_stage(canvas)

        canvas.bind("<Configure>", self._resize_liquid_stage)
        canvas.bind("<Motion>", self._on_stage_motion)
        canvas.bind("<Leave>", self._on_stage_leave)
        canvas.bind("<Button-1>", self._on_stage_click)

        self._wheel_delta = 0
        root.bind("<MouseWheel>", self._scroll_wheel, add="+")
        for key in ("Prior", "Next", "Home", "End", "Up", "Down"):
            root.bind(f"<{key}>", lambda event, key=key: self._scroll_key(key), add="+")
        root.protocol("WM_DELETE_WINDOW", self._hide)
        self.root.after(60, lambda: self._compose_scene(force=True))

    def _compute_layout(self, w, h):
        """计算整窗 Apple Liquid Glass 悬浮拓扑的精确几何布局（零重叠，一屏全览）。"""
        w = max(self._px(BASE_MIN_WIDTH), int(w))
        mx = self._px(18)
        my = self._px(14)

        # 1. 顶部悬浮玻璃条（整宽漂浮胶囊）
        hdr_h = self._px(58)
        hdr_box = (mx, my, w - mx, my + hdr_h)
        hdr_cy = (hdr_box[1] + hdr_box[3]) * 0.5

        # 顶栏 A-H 状态胶囊组（居中偏左，自动避让左右文字）
        n_let = len(self.letters)
        ah_w = self._px(46)
        ah_h = self._px(30)
        ah_gap = self._px(6)
        ah_total = n_let * ah_w + (n_let - 1) * ah_gap
        title_min_x = hdr_box[0] + self._px(290)
        obs_reserve = self._px(250)
        avail_l, avail_r = title_min_x, hdr_box[2] - obs_reserve
        if avail_r - avail_l < ah_total:
            ah_w = max(self._px(34), int((avail_r - avail_l - (n_let - 1) * self._px(4)) / max(1, n_let)))
            ah_gap = self._px(4)
            ah_total = n_let * ah_w + (n_let - 1) * ah_gap
        ah_start = max(avail_l, (avail_l + avail_r - ah_total) * 0.5)
        ah_boxes = []
        for i in range(n_let):
            ax0 = ah_start + i * (ah_w + ah_gap)
            ah_boxes.append((ax0, hdr_cy - ah_h / 2, ax0 + ah_w, hdr_cy + ah_h / 2))

        obs_w = self._px(214)
        obs_h = self._px(34)
        obs_box = (hdr_box[2] - self._px(14) - obs_w, hdr_cy - obs_h / 2, hdr_box[2] - self._px(14), hdr_cy + obs_h / 2)

        # 2. 列引导标题 + 8 行玻璃拓扑矩阵
        col_hdr_y = hdr_box[3] + self._px(18)
        rows_y0 = col_hdr_y + self._px(14)
        n_rows = len(self.row_ids)
        footer_h = self._px(52)
        footer_gap = self._px(14)
        # 在高屏下微调行高，让整窗呼吸感均衡舒展
        natural_row_h = self._px(68)
        avail_rows_h = h - rows_y0 - footer_gap - footer_h - my
        row_h = max(self._px(60), min(self._px(78), avail_rows_h / max(1, n_rows))) if avail_rows_h >= n_rows * self._px(60) else natural_row_h
        self._row_h = row_h
        self._top_hdr_h = rows_y0

        # 水平 4 大视觉列：左球形供电核 | 3D玻璃熔断管 | 中转跳玻璃胶囊 | 右侧玻璃终端卡
        hub_r = self._px(42)
        hub_cx = mx + hub_r + self._px(12)
        rail_x = hub_cx + hub_r + self._px(18)
        f_x0 = rail_x + self._px(24)
        f_x1 = f_x0 + self._px(122)
        r_x0 = f_x1 + self._px(26)
        r_x1 = r_x0 + self._px(144)
        card_x0 = r_x1 + self._px(26)
        card_x1 = max(card_x0 + self._px(420), w - mx)

        rail_top = rows_y0 + row_h * 0.5
        rail_bot = rows_y0 + (n_rows - 0.5) * row_h
        hub_cy = (rail_top + rail_bot) * 0.5

        # 3. 底部悬浮 Apple Dock 控制条
        rows_bottom = rows_y0 + n_rows * row_h
        foot_y0 = max(rows_bottom + footer_gap, h - my - footer_h)
        footer_box = (mx, foot_y0, w - mx, foot_y0 + footer_h)
        foot_cy = (footer_box[1] + footer_box[3]) * 0.5
        hide_btn_box = (footer_box[0] + self._px(12), foot_cy - self._px(17), footer_box[0] + self._px(138), foot_cy + self._px(17))
        exit_btn_box = (footer_box[2] - self._px(236), foot_cy - self._px(17), footer_box[2] - self._px(12), foot_cy + self._px(17))

        total_h = max(h, int(round(footer_box[3] + my)))

        # 按钮尺寸（全部圆角玻璃胶囊）
        btn_h = self._px(30)
        btn_w_start = self._px(64)
        btn_w_sub = self._px(56)
        btn_w_ro = self._px(64)
        btn_gap = self._px(7)
        badge_w = self._px(60)
        badge_h = self._px(28)

        return {
            "w": w, "h": total_h, "view_h": h, "mx": mx, "my": my,
            "hdr_box": hdr_box, "hdr_cy": hdr_cy, "ah_boxes": ah_boxes, "obs_box": obs_box,
            "col_hdr_y": col_hdr_y, "rows_y0": rows_y0, "row_h": row_h,
            "hub_cx": hub_cx, "hub_cy": hub_cy, "hub_r": hub_r,
            "rail_x": rail_x, "rail_top": rail_top, "rail_bot": rail_bot,
            "f_x0": f_x0, "f_x1": f_x1, "r_x0": r_x0, "r_x1": r_x1,
            "card_x0": card_x0, "card_x1": card_x1,
            "btn_h": btn_h, "btn_w_start": btn_w_start, "btn_w_sub": btn_w_sub,
            "btn_w_ro": btn_w_ro, "btn_gap": btn_gap, "badge_w": badge_w, "badge_h": badge_h,
            "footer_box": footer_box, "foot_cy": foot_cy,
            "hide_btn_box": hide_btn_box, "exit_btn_box": exit_btn_box,
        }

    def _init_liquid_glass_stage(self, c):
        """初始化全窗口 Apple Liquid Glass 图层：PIL 真实毛玻璃合成层 + 轻盈动态光效 + 锐利文字层。"""
        import tkinter as tk
        small = self._font("small")
        body = self._font("body")
        bold = self._font("body", "bold")
        row_font = self._font("row_name", "bold")
        title_font = self._font("title", "bold")

        # Layer 0: 整窗 PIL 合成的 Apple Liquid Glass 真实毛玻璃背景+玻璃卡片+3D熔断管+圆角按钮图
        self._canvas_bg_item = c.create_image(0, 0, anchor="nw", tags=("glass_scene",))

        # Layer 0.5: 轻盈动态星空闪烁微星 + 偶现流星（绝不遮挡文字，让星空真正活起来）
        twinkle_stars = []
        tw_cols = ("#ffffff", "#bae6fd", "#fef3c7", "#e9d5ff", "#7dd3fc")
        for i in range(22):
            # 轻柔闪烁星点仅落在开阔夜空区域（左侧星空与卡片缝隙），绝不挡文字
            if i < 12:
                xf = 0.02 + ((i * 0.61803398875) % 0.09)
                yf = 0.14 + ((i * 0.38196601125 * 1.9) % 0.72)
            else:
                xf = 0.50 + (((i - 12) * 0.61803398875) % 0.28)
                yf = 0.36 + (((i - 12) * 0.41421356237) % 0.50)
            r = max(1.2, self._px(1.2 + (i % 3) * 0.55))
            item = c.create_oval(0, 0, r, r, fill=tw_cols[i % len(tw_cols)], outline="", tags=("sky_fx",))
            twinkle_stars.append((item, xf, yf, r, i * 0.83))
        meteor_line = c.create_line(-50, -50, -50, -50, fill="#e0f2fe", width=max(1.5, self._px(1.6)), capstyle="round", tags=("sky_fx",))
        meteor_head = c.create_oval(-50, -50, -50, -50, fill="#ffffff", outline="#7dd3fc", width=1, tags=("sky_fx",))

        # Layer 1: 顶部悬浮玻璃条上的克制微动效 + 锐利文字
        hdr_glint = c.create_line(0, 0, 10, 0, fill="#ffffff", width=max(1, self._px(1.5)), capstyle="round")
        emb_ring = c.create_oval(0, 0, 1, 1, fill="", outline="#5de6c5", width=max(1, self._px(1.5)))
        emb_core = c.create_oval(0, 0, 1, 1, fill="#0c192b", outline="#e2f1ff", width=max(1.5, self._px(1.6)))
        emb_arc = c.create_line(0, 0, 1, 1, fill="#ffffff", width=max(2, self._px(2.1)), capstyle="round", joinstyle="round")
        hdr_title = c.create_text(0, 0, text="AI保险丝", font=title_font, fill="#ffffff", anchor="w")
        hdr_sub = c.create_text(0, 0, text="", font=body, fill="#9bb0cc", anchor="w")
        obs_ring = c.create_oval(0, 0, 1, 1, fill="", outline="#30d158", width=max(1, self._px(1.5)))
        obs_dot = c.create_oval(0, 0, 1, 1, fill="#30d158", outline="")
        obs_text = c.create_text(0, 0, text="0/8 放行 · --:--", font=bold, fill="#e8fff0", anchor="e")
        demo_banner = c.create_text(0, 0, text="", font=small, fill="#ffd60a", anchor="center")

        # A-H 顶栏胶囊文字
        ah_items = []
        for letter in self.letters:
            dot = c.create_oval(0, 0, 1, 1, fill="#ff453a", outline="")
            txt = c.create_text(0, 0, text=letter, font=bold, fill="#e2e8f0", anchor="w")
            ah_items.append({"dot": dot, "txt": txt})

        # 列标题（Apple 次级文字规范）
        col_hdrs = {
            "core": c.create_text(0, 0, text="供电核心", font=small, fill="#9fb2cc", anchor="center"),
            "fuse": c.create_text(0, 0, text="玻璃熔断管", font=small, fill="#9fb2cc", anchor="center"),
            "relay": c.create_text(0, 0, text="中转跳 (Relay)", font=small, fill="#9fb2cc", anchor="center"),
            "node": c.create_text(0, 0, text="实例 & 落地出口节点", font=small, fill="#9fb2cc", anchor="w"),
            "ops": c.create_text(0, 0, text="操作", font=small, fill="#9fb2cc", anchor="e"),
        }

        # 左侧球形玻璃供电核动态折射环 + 垂直液态母排光流
        rail_bg = c.create_line(0, 0, 0, 10, fill="#3b5070", width=max(2, self._px(2.4)), capstyle="round")
        rail_glow = c.create_line(0, 0, 0, 10, fill="#64d2ff", width=max(2.5, self._px(3.2)), capstyle="round")
        rail_pulse = c.create_oval(0, 0, 1, 1, fill="#ffffff", outline="#64d2ff", width=1)
        bus_link = c.create_line(0, 0, 10, 0, fill="#64d2ff", width=max(2, self._px(2.4)), capstyle="round")
        arc1 = c.create_arc(0, 0, 10, 10, start=0, extent=105, style="arc", outline="#7dd3fc", width=max(1.5, self._px(2.0)))
        arc2 = c.create_arc(0, 0, 10, 10, start=180, extent=105, style="arc", outline="#5eead4", width=max(1.5, self._px(2.0)))
        arc3 = c.create_arc(0, 0, 10, 10, start=60, extent=160, style="arc", outline="#e0f2fe", width=max(1, self._px(1.3)))
        hub_count = c.create_text(0, 0, text="0/8", font=title_font, fill="#ffffff", anchor="center")
        hub_lbl = c.create_text(0, 0, text="LOCAL HOST", font=small, fill="#a8bcd6", anchor="center")

        # 底部悬浮 Dock 按钮文字 + 状态栏文字
        hide_txt = c.create_text(0, 0, text="隐藏到托盘", font=body, fill="#f1f5f9", anchor="center")
        foot_status = c.create_text(0, 0, text="", font=small, fill="#9fb2cc", anchor="center")
        exit_txt = c.create_text(0, 0, text="退出监控（不关闭保险丝）", font=body, fill="#ffd7d5", anchor="center")

        # 悬停镜面高光环（鼠标移入任意玻璃胶囊时柔和点亮）
        self._hover_rect = c.create_line(0, 0, 0, 0, fill="#ffffff", width=max(1.5, self._px(1.8)), smooth=True, state="hidden")

        self._header_fx = {
            "hdr_glint": hdr_glint, "emb_ring": emb_ring, "emb_core": emb_core, "emb_arc": emb_arc,
            "hdr_title": hdr_title, "hdr_sub": hdr_sub, "obs_ring": obs_ring, "obs_dot": obs_dot,
            "obs_text": obs_text, "demo_banner": demo_banner, "ah_items": ah_items,
            "hide_txt": hide_txt, "foot_status": foot_status, "exit_txt": exit_txt,
        }
        self._hub_fx = {
            "rail_bg": rail_bg, "rail_glow": rail_glow, "rail_pulse": rail_pulse,
            "bus_link": bus_link, "arc1": arc1, "arc2": arc2, "arc3": arc3,
            "hub_count": hub_count, "hub_lbl": hub_lbl,
        }
        self._bg_fx = {"canvas": c, "col_hdrs": col_hdrs, "twinkle_stars": twinkle_stars, "meteor_line": meteor_line, "meteor_head": meteor_head}

        # 轻量按钮代理（兼容 _refresh_start_buttons 与脚本/测试调用，界面零丑陋方形 tk.Button！）
        class _GlassButtonProxy:
            def __init__(self, app, label, command):
                self._app = app
                self._text = label
                self._command = command
                self._state = "normal"

            def configure(self, **kw):
                if "state" in kw:
                    self._state = kw["state"]
                if "text" in kw:
                    self._text = kw["text"]

            def cget(self, key):
                if key == "state":
                    return self._state
                if key == "text":
                    return self._text
                return ""

            def invoke(self):
                if self._state != "disabled" and self._command is not None:
                    self._command()

        # Layer 2: 8 行悬浮玻璃拓扑的动态光丝 + 锐利文字层
        self.row_widgets = []
        tr_w = max(1.8, self._px(2.1))
        for idx, (instance_id, name, letter) in enumerate(zip(self.row_ids, self.row_names, self.letters)):
            transit_name = self._transit_map.get(instance_id)
            tag_row = f"row_{idx}"

            # 3段玻璃导光轨道
            t1 = c.create_line(0, 0, 1, 0, fill="#283852", width=tr_w, capstyle="round", tags=(tag_row,))
            t2 = c.create_line(0, 0, 1, 0, fill="#283852", width=tr_w, capstyle="round", tags=(tag_row,))
            t3 = c.create_line(0, 0, 1, 0, fill="#283852", width=tr_w, capstyle="round", tags=(tag_row,))
            direct_line = c.create_line(0, 0, 1, 0, fill="#3b4f6e", width=tr_w, capstyle="round", tags=(tag_row,)) if not transit_name else None
            direct_line_r = c.create_line(0, 0, 1, 0, fill="#3b4f6e", width=tr_w, capstyle="round", tags=(tag_row,)) if not transit_name else None

            # 3D 硼硅玻璃熔断管本体由 PIL 高精度合成，Canvas 仅叠加动态等离子熔丝、断口电极与端帽接触火光
            glow = c.create_rectangle(0, 0, 1, 1, fill="", outline="", state="hidden", tags=(tag_row,))
            tube = c.create_rectangle(0, 0, 1, 1, fill="", outline="", state="hidden", tags=(tag_row,))
            glare = c.create_line(0, 0, 1, 0, fill="", state="hidden", tags=(tag_row,))
            cap_l = c.create_rectangle(0, 0, 1, 1, fill="", outline="", state="hidden", tags=(tag_row,))
            cap_r = c.create_rectangle(0, 0, 1, 1, fill="", outline="", state="hidden", tags=(tag_row,))
            arc_gap = c.create_rectangle(0, 0, 1, 1, fill="", outline="", state="hidden", tags=(tag_row,))
            lead_l = c.create_line(0, 0, 1, 0, fill="#64748b", width=max(1.8, self._px(2.1)), capstyle="round", tags=(tag_row,))
            lead_r = c.create_line(0, 0, 1, 0, fill="#64748b", width=max(1.8, self._px(2.1)), capstyle="round", tags=(tag_row,))
            arc_glow = c.create_line(0, 0, 1, 0, fill="#2dd4bf", width=max(4.0, self._px(5.2)), capstyle="round", joinstyle="round", smooth=True, tags=(tag_row,))
            arc_core = c.create_line(0, 0, 1, 0, fill="#f0fdff", width=max(1.5, self._px(1.9)), capstyle="round", joinstyle="round", smooth=True, tags=(tag_row,))
            term_l = c.create_oval(-20, -20, -20, -20, fill="#e0f2fe", outline="#5eead4", width=1, state="hidden", tags=(tag_row,))
            term_r = c.create_oval(-20, -20, -20, -20, fill="#e0f2fe", outline="#5eead4", width=1, state="hidden", tags=(tag_row,))

            # 中转跳文字与指示点
            relay_dot = c.create_oval(0, 0, 1, 1, fill="#64748b", outline="", tags=(tag_row,)) if transit_name else None
            relay_txt = c.create_text(0, 0, text=transit_name if transit_name else "直通", font=small, fill="#94a3b8", anchor="w" if transit_name else "center", tags=(tag_row,))

            # 流动液态光珠（仅在线放行时轻柔划过轨道）
            er = max(2.2, self._px(2.8))
            e1 = c.create_oval(-20, -20, -20, -20, fill="#ffffff", outline="#6ee7b7", width=1, tags=(tag_row,))
            e2 = c.create_oval(-20, -20, -20, -20, fill="#a7f3d0", outline="#ffffff", width=1, tags=(tag_row,))
            e3 = c.create_oval(-20, -20, -20, -20, fill="#64d2ff", outline="#ffffff", width=1, tags=(tag_row,))

            # 卡片内发光状态球 + 锐利苹果风排版文字
            led_halo = c.create_oval(0, 0, 1, 1, fill="", outline="#5c1b22", width=max(1.2, self._px(1.5)), tags=(tag_row,))
            led_dot = c.create_oval(0, 0, 1, 1, fill="#ff453a", outline="", tags=(tag_row,))
            name_item = c.create_text(0, 0, text=name, font=row_font, fill="#e2e8f0", anchor="w", tags=(tag_row,))
            node_item = c.create_text(0, 0, text="", font=body, fill="#cbd5e1", anchor="w", tags=(tag_row,))
            hb_item = c.create_text(0, 0, text="", font=small, fill="#94a3b8", anchor="e", tags=(tag_row,))
            badge_txt = c.create_text(0, 0, text="离线", font=bold, fill="#ffd7d5", anchor="center", tags=(tag_row,))

            # 圆角玻璃胶囊按钮文字（A-F 全套操作；H 支持合规启动/运行态；G 保持只读）
            is_ctrl = instance_id in ROW_IDS
            is_start_only = (instance_id == "antigravity_h")
            if is_ctrl:
                b_start_txt = c.create_text(0, 0, text="启动", font=body, fill="#f8fafc", anchor="center", tags=(tag_row,))
                b_det_txt = c.create_text(0, 0, text="详情", font=body, fill="#d4e6f9", anchor="center", tags=(tag_row,))
                b_log_txt = c.create_text(0, 0, text="日志", font=body, fill="#cbd5e1", anchor="center", tags=(tag_row,))
                b_ro_txt = None
                start_button = _GlassButtonProxy(self, "启动", lambda id_=instance_id: self._request_start(id_))
                details_button = _GlassButtonProxy(self, "详情", lambda id_=instance_id: self._request_frontend_info("details", id_))
                logs_button = _GlassButtonProxy(self, "日志", lambda id_=instance_id: self._request_frontend_info("logs", id_))
            elif is_start_only:
                b_start_txt = c.create_text(0, 0, text="启动", font=body, fill="#f8fafc", anchor="center", tags=(tag_row,))
                b_det_txt = b_log_txt = b_ro_txt = None
                start_button = _GlassButtonProxy(self, "启动", lambda id_=instance_id: self._request_start(id_))
                details_button = logs_button = None
            else:
                b_start_txt = b_det_txt = b_log_txt = None
                b_ro_txt = c.create_text(0, 0, text="只读", font=small, fill="#9fb2cc", anchor="center", tags=(tag_row,))
                start_button = details_button = logs_button = None

            msg_item = c.create_text(0, 0, text="", font=small, fill=CYAN, anchor="sw", tags=(tag_row,))
            dummy_metrics = tk.Label(self.root, text="")
            dummy_detail = tk.Label(self.root, text="")

            self.row_widgets.append({
                "id": instance_id, "letter": letter, "idx": idx, "has_transit": bool(transit_name), "brand": _detect_ai_brand(name),
                "is_ctrl": is_ctrl, "is_start_only": is_start_only, "ry": 0.0, "tx0": 0.0, "tx1": 10.0, "th": 20.0, "er": er,
                "t1": t1, "t2": t2, "t3": t3, "direct_line": direct_line, "direct_line_r": direct_line_r,
                "glow": glow, "tube": tube, "glare": glare, "cap_l": cap_l, "cap_r": cap_r,
                "lead_l": lead_l, "lead_r": lead_r, "term_l": term_l, "term_r": term_r,
                "arc_glow": arc_glow, "arc_core": arc_core, "arc_gap": arc_gap,
                "relay_dot": relay_dot, "relay_txt": relay_txt,
                "e1": e1, "e2": e2, "e3": e3,
                "led_halo": led_halo, "led_dot": led_dot,
                "name_item": name_item, "node_item": node_item, "hb_item": hb_item,
                "badge_txt": badge_txt,
                "b_start_txt": b_start_txt, "b_det_txt": b_det_txt, "b_log_txt": b_log_txt, "b_ro_txt": b_ro_txt,
                "msg_item": msg_item,
                "start_button": start_button, "details_button": details_button, "logs_button": logs_button,
                "metrics": dummy_metrics, "detail": dummy_detail,
            })

    def _layout_stage_items(self):
        """根据当前窗口尺寸与绿灯置顶顺序排布全部元素，并生成按钮精确点击热区。"""
        c = self.canvas
        geo = self._compute_layout(self._stage_w, self._stage_h)
        self._layout_geo = geo
        w, h = geo["w"], geo["h"]

        # 仅在内容超出视口高度时显示极简滚动条
        if h > geo["view_h"] + 4:
            if not self._scrollbar.winfo_ismapped():
                self._scrollbar.pack(side="right", fill="y")
        else:
            if self._scrollbar.winfo_ismapped():
                self._scrollbar.pack_forget()

        hfx = self._header_fx
        hdr_x0, hdr_y0, hdr_x1, hdr_y1 = geo["hdr_box"]
        hdr_cy = geo["hdr_cy"]
        er = self._px(16)
        ex = hdr_x0 + self._px(30)
        hfx["ex"], hfx["ey"], hfx["er"] = ex, hdr_cy, er
        c.coords(hfx["emb_core"], ex - er, hdr_cy - er, ex + er, hdr_cy + er)
        c.coords(hfx["hdr_title"], ex + er + self._px(14), hdr_cy)
        tb = c.bbox(hfx["hdr_title"])
        sub_x = (tb[2] + self._px(10)) if tb else (ex + er + self._px(140))
        c.coords(hfx["hdr_sub"], sub_x, hdr_cy + self._px(1))
        c.coords(hfx["demo_banner"], w * 0.5, hdr_y0 - self._px(6))

        obs_x0, obs_y0, obs_x1, obs_y1 = geo["obs_box"]
        obs_cy = (obs_y0 + obs_y1) * 0.5
        hfx["obs_dx"] = obs_x0 + self._px(18)
        hfx["obs_dy"] = obs_cy
        c.coords(hfx["obs_text"], obs_x1 - self._px(14), obs_cy)

        # A-H 顶栏状态胶囊
        hits = []
        for idx, (box, item) in enumerate(zip(geo["ah_boxes"], hfx["ah_items"])):
            ax0, ay0, ax1, ay1 = box
            acy = (ay0 + ay1) * 0.5
            dr = self._px(3.8)
            dx = ax0 + self._px(12)
            c.coords(item["dot"], dx - dr, acy - dr, dx + dr, acy + dr)
            c.coords(item["txt"], dx + self._px(8), acy)
            hits.append((f"ah_{idx}", box, lambda i=idx: self._jump_to_instance(i), True))

        # 列标题
        ch_d = self._bg_fx["col_hdrs"]
        ty = geo["col_hdr_y"]
        c.coords(ch_d["core"], geo["hub_cx"], ty)
        c.coords(ch_d["fuse"], (geo["f_x0"] + geo["f_x1"]) * 0.5, ty)
        c.coords(ch_d["relay"], (geo["r_x0"] + geo["r_x1"]) * 0.5, ty)
        c.coords(ch_d["node"], geo["card_x0"] + self._px(18), ty)
        c.coords(ch_d["ops"], geo["card_x1"] - self._px(22), ty)

        # 左侧球形玻璃供电核
        hub = self._hub_fx
        cx, cy, r = geo["hub_cx"], geo["hub_cy"], geo["hub_r"]
        ro, rm = r * 1.13, r * 0.86
        hub.update({
            "cx": cx, "cy": cy, "r": r, "ro": ro, "rm": rm,
            "rail_x": geo["rail_x"], "rail_top": geo["rail_top"], "rail_bot": geo["rail_bot"],
        })
        c.coords(hub["rail_bg"], geo["rail_x"], geo["rail_top"], geo["rail_x"], geo["rail_bot"])
        c.coords(hub["bus_link"], cx + r + self._px(2), cy, geo["rail_x"], cy)
        c.coords(hub["arc1"], cx - ro, cy - ro, cx + ro, cy + ro)
        c.coords(hub["arc2"], cx - ro, cy - ro, cx + ro, cy + ro)
        c.coords(hub["arc3"], cx - rm, cy - rm, cx + rm, cy + rm)
        c.coords(hub["hub_count"], cx, cy - self._px(1))
        c.coords(hub["hub_lbl"], cx, cy + r + self._px(18))

        # 8 行绿灯置顶拓扑布局
        order = self._display_order if self._display_order else list(range(len(self.row_widgets)))
        f_x0, f_x1 = geo["f_x0"], geo["f_x1"]
        r_x0, r_x1 = geo["r_x0"], geo["r_x1"]
        card_x0, card_x1 = geo["card_x0"], geo["card_x1"]
        rail_x = geo["rail_x"]
        row_h = geo["row_h"]
        card_h = row_h - self._px(11)
        cap_w = max(10, int(round((f_x1 - f_x0) * 0.165)))
        tx0, tx1 = f_x0 + cap_w + self._px(1), f_x1 - cap_w - self._px(1)
        th, ch = row_h * 0.43, row_h * 0.49
        lr = self._px(4.8)
        has_any_brand = any(w.get("brand") for w in self.row_widgets)
        lx = card_x0 + self._px(18 if has_any_brand else 22)
        brand_sz = max(20, min(self._px(28), int(card_h * 0.60)))
        brand_cx = card_x0 + self._px(44)
        name_x = card_x0 + self._px(68 if has_any_brand else 40)

        row_geos = []
        for slot, orig_idx in enumerate(order):
            wd = self.row_widgets[orig_idx]
            ry = geo["rows_y0"] + (slot + 0.5) * row_h
            cy0, cy1 = ry - card_h / 2, ry + card_h / 2
            wd["ry"], wd["tx0"], wd["tx1"], wd["th"] = ry, tx0, tx1, th
            wd["f_x0"], wd["f_x1"], wd["r_x0"], wd["r_x1"], wd["card_x0"], wd["rail_x"] = f_x0, f_x1, r_x0, r_x1, card_x0, rail_x

            c.coords(wd["t1"], rail_x, ry, f_x0, ry)
            c.coords(wd["t2"], f_x1, ry, r_x0, ry)
            c.coords(wd["t3"], r_x1, ry, card_x0, ry)
            c.coords(wd["glow"], f_x0 - self._px(3), ry - ch / 2 - self._px(3), f_x1 + self._px(3), ry + ch / 2 + self._px(3))
            c.coords(wd["tube"], tx0, ry - th / 2, tx1, ry + th / 2)
            c.coords(wd["glare"], tx0 + self._px(5), ry - th * 0.28, tx1 - self._px(5), ry - th * 0.28)
            c.coords(wd["cap_l"], f_x0, ry - ch / 2, f_x0 + cap_w, ry + ch / 2)
            c.coords(wd["cap_r"], f_x1 - cap_w, ry - ch / 2, f_x1, ry + ch / 2)

            rh = row_h * 0.48
            if wd["has_transit"]:
                relay_box = (r_x0, ry - rh / 2, r_x1, ry + rh / 2)
                dr = self._px(3.5)
                c.coords(wd["relay_dot"], r_x0 + self._px(12) - dr, ry - dr, r_x0 + self._px(12) + dr, ry + dr)
                c.coords(wd["relay_txt"], r_x0 + self._px(22), ry)
            else:
                rmid = (r_x0 + r_x1) * 0.5
                pw = self._px(29)
                relay_box = (rmid - pw, ry - self._px(13), rmid + pw, ry + self._px(13))
                c.coords(wd["direct_line"], r_x0, ry, relay_box[0] - self._px(2), ry)
                c.coords(wd["direct_line_r"], relay_box[2] + self._px(2), ry, r_x1, ry)
                c.coords(wd["relay_txt"], rmid, ry)

            c.coords(wd["led_halo"], lx - lr * 1.9, ry - lr * 1.9, lx + lr * 1.9, ry + lr * 1.9)
            c.coords(wd["led_dot"], lx - lr, ry - lr, lx + lr, ry + lr)
            c.coords(wd["name_item"], name_x, ry)

            # 右侧圆角玻璃按钮胶囊精确排布（零重叠）
            bh = geo["btn_h"]
            bgap = geo["btn_gap"]
            btn_boxes = {}
            right_edge = card_x1 - self._px(12)
            if wd["is_ctrl"]:
                bx_log = (right_edge - geo["btn_w_sub"], ry - bh / 2, right_edge, ry + bh / 2)
                bx_det = (bx_log[0] - bgap - geo["btn_w_sub"], ry - bh / 2, bx_log[0] - bgap, ry + bh / 2)
                bx_sta = (bx_det[0] - bgap - geo["btn_w_start"], ry - bh / 2, bx_det[0] - bgap, ry + bh / 2)
                btn_boxes = {"start": bx_sta, "details": bx_det, "logs": bx_log}
                c.coords(wd["b_start_txt"], (bx_sta[0] + bx_sta[2]) * 0.5, ry)
                c.coords(wd["b_det_txt"], (bx_det[0] + bx_det[2]) * 0.5, ry)
                c.coords(wd["b_log_txt"], (bx_log[0] + bx_log[2]) * 0.5, ry)
                left_of_btns = bx_sta[0]
                iid = wd["id"]
                hits.append((f"start_{iid}", bx_sta, lambda id_=iid, w_=wd: w_["start_button"].invoke(), wd["start_button"].cget("state") != "disabled"))
                hits.append((f"det_{iid}", bx_det, lambda id_=iid, w_=wd: w_["details_button"].invoke(), wd["details_button"].cget("state") != "disabled"))
                hits.append((f"log_{iid}", bx_log, lambda id_=iid, w_=wd: w_["logs_button"].invoke(), wd["logs_button"].cget("state") != "disabled"))
            elif wd.get("is_start_only"):
                bx_sta = (right_edge - geo["btn_w_start"], ry - bh / 2, right_edge, ry + bh / 2)
                btn_boxes = {"start": bx_sta}
                c.coords(wd["b_start_txt"], (bx_sta[0] + bx_sta[2]) * 0.5, ry)
                left_of_btns = bx_sta[0]
                iid = wd["id"]
                hits.append((f"start_{iid}", bx_sta, lambda id_=iid, w_=wd: w_["start_button"].invoke(), wd["start_button"].cget("state") != "disabled"))
            else:
                bx_ro = (right_edge - geo["btn_w_ro"], ry - bh / 2, right_edge, ry + bh / 2)
                btn_boxes = {"ro": bx_ro}
                c.coords(wd["b_ro_txt"], (bx_ro[0] + bx_ro[2]) * 0.5, ry)
                left_of_btns = bx_ro[0]

            # 状态玻璃胶囊 [放行] / [离线]
            badge_x1 = left_of_btns - self._px(12)
            badge_x0 = badge_x1 - geo["badge_w"]
            badge_box = (badge_x0, ry - geo["badge_h"] / 2, badge_x1, ry + geo["badge_h"] / 2)
            c.coords(wd["badge_txt"], (badge_x0 + badge_x1) * 0.5, ry)

            # 心跳 & 出口节点（按可用宽度动态定位与避让）
            hb_x = badge_x0 - self._px(14)
            c.coords(wd["hb_item"], hb_x, ry)
            nb = c.bbox(wd["name_item"])
            node_x = (nb[2] + self._px(14)) if nb else (card_x0 + self._px(210))
            c.coords(wd["node_item"], node_x, ry)
            c.coords(wd["msg_item"], name_x, cy1 - self._px(3))

            row_geos.append({
                "orig_idx": orig_idx, "color": self._row_colors[orig_idx] if orig_idx < len(self._row_colors) else "red",
                "ry": ry, "cy0": cy0, "cy1": cy1, "has_transit": wd["has_transit"],
                "relay_box": relay_box, "card_box": (card_x0, cy0, card_x1, cy1),
                "badge_box": badge_box, "btn_boxes": btn_boxes, "is_ctrl": wd["is_ctrl"],
                "brand": wd.get("brand"), "brand_cx": brand_cx, "brand_sz": brand_sz,
                "start_disabled": bool(wd["start_button"] and wd["start_button"].cget("state") == "disabled"),
                "start_running": bool((not self._demo_mode) and (wd["id"] in self._running_clients)),
            })

        geo["row_geos"] = row_geos

        # 底部悬浮 Dock 按钮文字与热区
        hb = geo["hide_btn_box"]
        eb = geo["exit_btn_box"]
        c.coords(hfx["hide_txt"], (hb[0] + hb[2]) * 0.5, geo["foot_cy"])
        c.coords(hfx["foot_status"], w * 0.5, geo["foot_cy"])
        c.coords(hfx["exit_txt"], (eb[0] + eb[2]) * 0.5, geo["foot_cy"])
        hits.append(("btn_hide", hb, self._hide, True))
        hits.append(("btn_exit", eb, self.stop_event.set, True))
        self._hit_regions = hits

        c.configure(scrollregion=(0, 0, w, h))

    def _compose_scene(self, force=False):
        """在 PIL 中合成整窗真实深色 Apple Liquid Glass（暗曜石毛玻璃 + 135° 珠光镜面边 + 3D 钛金玻璃熔断管 + 柔和发光灯晕）。"""
        if self.root is None or self._layout_geo is None:
            return
        try:
            from PIL import Image, ImageEnhance, ImageFilter, ImageTk
        except Exception:
            return

        geo = self._layout_geo
        w, h = max(320, int(geo["w"])), max(240, int(geo["h"]))
        state_sig = (
            w, h,
            tuple(self._row_colors),
            tuple(self._display_order or ()),
            tuple(sorted(self._start_busy)),
            tuple(sorted(self._running_clients)),
            tuple(w.get("brand") for w in self.row_widgets),
            bool(self._demo_mode),
        )
        if not force and state_sig == self._scene_cache_key and self._scene_photo is not None:
            return
        self._scene_cache_key = state_sig

        # 1. 深色曜石壁纸与预模糊折射层（仅窗口尺寸变化时重建）
        if self._backdrop_img is None or self._backdrop_img.width != w or self._backdrop_img.height != h:
            wall = _render_apple_wallpaper(w, h)
            self._backdrop_img = wall
            # Apple Dark Mode 星空晶透毛玻璃折射底：适度高斯柔焦，让星空与 AI 娘化星图轮廓透过玻璃清晰可见！
            bf = wall.filter(ImageFilter.GaussianBlur(radius=max(2, self._px(3.2))))
            bf = ImageEnhance.Color(bf).enhance(1.38)
            bf = ImageEnhance.Brightness(bf).enhance(1.06)
            self._backdrop_frost = bf
            pf = wall.filter(ImageFilter.GaussianBlur(radius=max(2, self._px(2.8))))
            pf = ImageEnhance.Color(pf).enhance(1.45)
            pf = ImageEnhance.Brightness(pf).enhance(1.12)
            self._backdrop_pill_frost = pf

        dst = self._backdrop_img.convert("RGBA")
        bf = self._backdrop_frost
        pf = self._backdrop_pill_frost
        sw_card = max(1.2, self._px(1.25))
        sw_pill = max(1.0, self._px(1.05))
        sh_blur = max(8, self._px(12))
        sh_dy = max(3, self._px(5))
        green_cnt = sum(1 for col in self._row_colors if col == "green")

        # 2. 顶部悬浮暗曜石 Apple Liquid Glass 标题舱
        _composite_liquid_glass(
            dst, bf, geo["hdr_box"], radius=self._px(20),
            body_dark=(5, 9, 20, 76),
            top_tint=(255, 255, 255, 32), mid_tint=(255, 255, 255, 6), bot_tint=(255, 255, 255, 16),
            rim_tl=(255, 255, 255, 178), rim_mid=(255, 255, 255, 28), rim_br=(255, 255, 255, 78),
            stroke_w=sw_card, shadow_alpha=130, shadow_blur=sh_blur, shadow_dy=sh_dy,
        )

        # 顶栏 A-H 迷你液态玻璃胶囊
        for idx, box in enumerate(geo["ah_boxes"]):
            ck = self._row_colors[idx] if idx < len(self._row_colors) else "red"
            r_pill = (box[3] - box[1]) * 0.5
            if ck == "green":
                _composite_liquid_glass(
                    dst, pf, box, radius=r_pill,
                    body_dark=(10, 56, 36, 150),
                    top_tint=(72, 238, 150, 56), mid_tint=(16, 126, 72, 26), bot_tint=(110, 255, 195, 34),
                    rim_tl=(190, 255, 224, 210), rim_mid=(56, 220, 140, 54), rim_br=(120, 250, 200, 118),
                    stroke_w=sw_pill, shadow_alpha=68, shadow_blur=max(4, self._px(5)), shadow_dy=2, refract_shift=2,
                )
            elif ck == "amber":
                _composite_liquid_glass(
                    dst, pf, box, radius=r_pill,
                    body_dark=(52, 34, 8, 150),
                    top_tint=(255, 214, 10, 52), mid_tint=(160, 100, 8, 28), bot_tint=(255, 220, 100, 32),
                    rim_tl=(255, 240, 165, 195), rim_mid=(255, 180, 10, 52), rim_br=(255, 220, 120, 102),
                    stroke_w=sw_pill, shadow_alpha=60, shadow_blur=max(4, self._px(5)), shadow_dy=2, refract_shift=2,
                )
            else:
                _composite_liquid_glass(
                    dst, pf, box, radius=r_pill,
                    body_dark=(10, 14, 26, 148),
                    top_tint=(255, 255, 255, 20), mid_tint=(255, 255, 255, 4), bot_tint=(255, 255, 255, 10),
                    rim_tl=(255, 255, 255, 105), rim_mid=(255, 255, 255, 18), rim_br=(255, 255, 255, 48),
                    stroke_w=sw_pill, shadow_alpha=48, shadow_blur=max(3, self._px(4)), shadow_dy=2, refract_shift=2,
                )

        # 顶栏右侧实时计数玻璃胶囊
        obs_box = geo["obs_box"]
        obs_ok = bool(self.view.get("observer", {}).get("ok"))
        _composite_liquid_glass(
            dst, pf, obs_box, radius=(obs_box[3] - obs_box[1]) * 0.5,
            body_dark=(8, 44, 32, 152) if obs_ok else (52, 14, 22, 158),
            top_tint=(56, 232, 146, 48) if obs_ok else (255, 80, 90, 44),
            mid_tint=(12, 62, 42, 30) if obs_ok else (70, 18, 28, 34),
            bot_tint=(100, 245, 195, 30) if obs_ok else (255, 110, 120, 26),
            rim_tl=(185, 255, 222, 200) if obs_ok else (255, 190, 195, 170),
            rim_mid=(60, 220, 145, 46) if obs_ok else (255, 90, 100, 44),
            rim_br=(115, 245, 205, 112) if obs_ok else (255, 140, 150, 82),
            stroke_w=sw_pill, shadow_alpha=72, shadow_blur=max(5, self._px(6)), shadow_dy=2, refract_shift=2,
        )

        # 3. 左侧悬浮球形暗曜石液态玻璃供电核心
        _composite_glass_orb(dst, bf, geo["hub_cx"], geo["hub_cy"], geo["hub_r"], green_cnt, stroke_w=max(1.5, self._px(1.5)))

        # 4. 8 行 3D 钛金玻璃熔断管 + 中转跳玻璃胶囊 + 暗曜石液态玻璃卡片 + 圆角操作按钮
        f_x0, f_x1 = geo["f_x0"], geo["f_x1"]
        tube_h = geo["row_h"] * 0.43
        cap_h = geo["row_h"] * 0.49
        card_rad = self._px(17)
        led_x = geo["card_x0"] + self._px(22)
        for rg in geo["row_geos"]:
            ck = rg["color"]
            ry = rg["ry"]

            # 4a. 3D 硼硅石英玻璃熔断管 + 精密拉丝钛金属端盖
            _composite_glass_fuse(dst, bf, f_x0, f_x1, ry, tube_h, cap_h, ck, stroke_w=sw_pill)

            # 4b. 中转跳玻璃胶囊 / 直通微胶囊
            rb = rg["relay_box"]
            r_rad = (rb[3] - rb[1]) * 0.5
            if ck == "green":
                _composite_liquid_glass(
                    dst, pf, rb, radius=r_rad,
                    body_dark=(6, 28, 38, 92) if rg["has_transit"] else (6, 18, 32, 98),
                    top_tint=(180, 255, 240, 42) if rg["has_transit"] else (160, 240, 255, 28),
                    mid_tint=(12, 82, 84, 24) if rg["has_transit"] else (10, 40, 56, 20),
                    bot_tint=(110, 245, 225, 28),
                    rim_tl=(205, 255, 242, 195) if rg["has_transit"] else (165, 235, 248, 145),
                    rim_mid=(80, 220, 205, 42), rim_br=(130, 240, 230, 102),
                    stroke_w=sw_pill, shadow_alpha=88, shadow_blur=max(5, self._px(7)), shadow_dy=3, refract_shift=2,
                )
            elif ck == "amber":
                _composite_liquid_glass(
                    dst, pf, rb, radius=r_rad,
                    body_dark=(38, 26, 8, 150),
                    top_tint=(255, 230, 165, 36), mid_tint=(92, 62, 10, 28), bot_tint=(255, 210, 110, 26),
                    rim_tl=(255, 238, 175, 178), rim_mid=(255, 190, 40, 44), rim_br=(255, 215, 120, 92),
                    stroke_w=sw_pill, shadow_alpha=76, shadow_blur=max(5, self._px(6)), shadow_dy=3, refract_shift=2,
                )
            else:
                _composite_liquid_glass(
                    dst, pf, rb, radius=r_rad,
                    body_dark=(6, 11, 24, 98 if rg["has_transit"] else 108),
                    top_tint=(255, 255, 255, 20 if rg["has_transit"] else 14),
                    mid_tint=(255, 255, 255, 4),
                    bot_tint=(255, 255, 255, 10),
                    rim_tl=(255, 255, 255, 118 if rg["has_transit"] else 86),
                    rim_mid=(255, 255, 255, 20), rim_br=(255, 255, 255, 50),
                    stroke_w=sw_pill, shadow_alpha=64, shadow_blur=max(4, self._px(6)), shadow_dy=3, refract_shift=2,
                )

            # 4c. 右侧悬浮暗曜石 Apple Liquid Glass 行卡片
            cb = rg["card_box"]
            if ck == "green":
                _composite_liquid_glass(
                    dst, bf, cb, radius=card_rad,
                    body_dark=(5, 22, 30, 74),
                    top_tint=(215, 255, 244, 38), mid_tint=(24, 120, 102, 14), bot_tint=(140, 245, 225, 24),
                    rim_tl=(210, 255, 238, 215), rim_mid=(95, 230, 200, 46), rim_br=(145, 248, 225, 118),
                    stroke_w=sw_card, shadow_alpha=136, shadow_blur=sh_blur, shadow_dy=sh_dy,
                    accent_glow=((48, 209, 88, 44), "left"), refract_shift=3,
                )
                _composite_radial_glow(dst, led_x, ry, self._px(14), (48, 209, 88, 115))
            elif ck == "amber":
                _composite_liquid_glass(
                    dst, bf, cb, radius=card_rad,
                    body_dark=(28, 20, 8, 142),
                    top_tint=(255, 238, 185, 34), mid_tint=(255, 180, 40, 14), bot_tint=(255, 215, 120, 22),
                    rim_tl=(255, 242, 190, 200), rim_mid=(255, 185, 30, 46), rim_br=(255, 215, 115, 102),
                    stroke_w=sw_card, shadow_alpha=125, shadow_blur=sh_blur, shadow_dy=sh_dy,
                    accent_glow=((255, 159, 10, 38), "left"), refract_shift=3,
                )
                _composite_radial_glow(dst, led_x, ry, self._px(13), (255, 190, 10, 105))
            else:
                _composite_liquid_glass(
                    dst, bf, cb, radius=card_rad,
                    body_dark=(5, 9, 20, 76),
                    top_tint=(255, 255, 255, 22), mid_tint=(255, 255, 255, 4), bot_tint=(255, 255, 255, 12),
                    rim_tl=(255, 255, 255, 126), rim_mid=(255, 255, 255, 20), rim_br=(255, 255, 255, 56),
                    stroke_w=sw_card, shadow_alpha=106, shadow_blur=max(7, self._px(10)), shadow_dy=max(3, self._px(4)),
                    refract_shift=2,
                )
                _composite_radial_glow(dst, led_x, ry, self._px(11), (255, 69, 58, 72))

            # 4c-brand. 卡片内 AI 品牌玻璃图标徽章（ChatGPT / Gemini / Claude / Grok）
            if rg.get("brand"):
                _composite_ai_brand_badge(dst, rg["brand_cx"], ry, rg.get("brand_sz", self._px(26)), rg["brand"], ck)

            # 4d. 卡片内高对比状态玻璃胶囊 [放行] / [离线]
            bb = rg["badge_box"]
            brad = (bb[3] - bb[1]) * 0.5
            if ck == "green":
                _composite_liquid_glass(
                    dst, pf, bb, radius=brad,
                    body_dark=(12, 76, 44, 165),
                    top_tint=(56, 232, 138, 72), mid_tint=(20, 140, 76, 42), bot_tint=(100, 245, 180, 44),
                    rim_tl=(195, 255, 224, 205), rim_mid=(56, 225, 138, 60), rim_br=(125, 248, 192, 118),
                    stroke_w=sw_pill, shadow_alpha=54, shadow_blur=4, shadow_dy=2, refract_shift=1,
                )
            elif ck == "amber":
                _composite_liquid_glass(
                    dst, pf, bb, radius=brad,
                    body_dark=(76, 48, 8, 165),
                    top_tint=(255, 214, 10, 68), mid_tint=(155, 98, 10, 44), bot_tint=(255, 220, 110, 40),
                    rim_tl=(255, 242, 180, 195), rim_mid=(255, 180, 20, 56), rim_br=(255, 220, 120, 102),
                    stroke_w=sw_pill, shadow_alpha=50, shadow_blur=4, shadow_dy=2, refract_shift=1,
                )
            else:
                _composite_liquid_glass(
                    dst, pf, bb, radius=brad,
                    body_dark=(74, 16, 26, 168),
                    top_tint=(255, 86, 94, 58), mid_tint=(118, 22, 36, 48), bot_tint=(255, 110, 120, 34),
                    rim_tl=(255, 178, 184, 160), rim_mid=(220, 62, 78, 52), rim_br=(255, 145, 155, 86),
                    stroke_w=sw_pill, shadow_alpha=48, shadow_blur=4, shadow_dy=2, refract_shift=1,
                )

            # 4e. 圆角 Apple Liquid Glass 操作按钮胶囊（启动 / 详情 / 日志 / 只读）
            for bkey, bbox in rg["btn_boxes"].items():
                pr = (bbox[3] - bbox[1]) * 0.5
                if bkey == "start":
                    if rg.get("start_running"):
                        # 客户端已在运行：清透翡翠磨砂状态胶囊（不可误点重复启动）
                        b_dk = (10, 52, 36, 146)
                        t_top, t_mid, t_bot = (76, 232, 158, 42), (18, 112, 74, 24), (110, 245, 190, 24)
                        r_tl, r_br = (176, 252, 218, 162), (96, 228, 174, 88)
                    elif rg["start_disabled"]:
                        b_dk = (14, 18, 30, 158)
                        t_top, t_mid, t_bot = (255, 255, 255, 14), (255, 255, 255, 3), (255, 255, 255, 8)
                        r_tl, r_br = (255, 255, 255, 68), (255, 255, 255, 28)
                    else:
                        # Apple 标志性蓝宝石液态玻璃主按钮
                        b_dk = (10, 58, 132, 165)
                        t_top, t_mid, t_bot = (100, 188, 255, 76), (16, 116, 236, 44), (120, 200, 255, 44)
                        r_tl, r_br = (210, 240, 255, 210), (115, 195, 255, 122)
                elif bkey == "ro":
                    b_dk = (12, 16, 28, 156)
                    t_top, t_mid, t_bot = (255, 255, 255, 16), (255, 255, 255, 4), (255, 255, 255, 10)
                    r_tl, r_br = (255, 255, 255, 92), (255, 255, 255, 42)
                else:
                    b_dk = (14, 20, 34, 150)
                    t_top, t_mid, t_bot = (255, 255, 255, 30), (255, 255, 255, 6), (255, 255, 255, 16)
                    r_tl, r_br = (255, 255, 255, 152), (255, 255, 255, 72)
                _composite_liquid_glass(
                    dst, pf, bbox, radius=pr,
                    body_dark=b_dk, top_tint=t_top, mid_tint=t_mid, bot_tint=t_bot,
                    rim_tl=r_tl, rim_mid=(255, 255, 255, 30), rim_br=r_br,
                    stroke_w=sw_pill, shadow_alpha=54, shadow_blur=4, shadow_dy=2, refract_shift=1,
                )

        # 5. 底部悬浮 Apple Dock 暗曜石玻璃条 + 圆角控制按钮
        _composite_liquid_glass(
            dst, bf, geo["footer_box"], radius=self._px(20),
            body_dark=(6, 10, 22, 96),
            top_tint=(255, 255, 255, 30), mid_tint=(255, 255, 255, 6), bot_tint=(255, 255, 255, 16),
            rim_tl=(255, 255, 255, 172), rim_mid=(255, 255, 255, 28), rim_br=(255, 255, 255, 80),
            stroke_w=sw_card, shadow_alpha=128, shadow_blur=sh_blur, shadow_dy=sh_dy,
        )
        hb = geo["hide_btn_box"]
        _composite_liquid_glass(
            dst, pf, hb, radius=(hb[3] - hb[1]) * 0.5,
            body_dark=(16, 24, 40, 152),
            top_tint=(255, 255, 255, 38), mid_tint=(255, 255, 255, 10), bot_tint=(255, 255, 255, 20),
            rim_tl=(255, 255, 255, 185), rim_mid=(255, 255, 255, 34), rim_br=(255, 255, 255, 92),
            stroke_w=sw_pill, shadow_alpha=58, shadow_blur=5, shadow_dy=2, refract_shift=1,
        )
        eb = geo["exit_btn_box"]
        _composite_liquid_glass(
            dst, pf, eb, radius=(eb[3] - eb[1]) * 0.5,
            body_dark=(76, 16, 26, 164),
            top_tint=(255, 92, 102, 56), mid_tint=(126, 22, 36, 44), bot_tint=(255, 120, 130, 34),
            rim_tl=(255, 195, 200, 185), rim_mid=(255, 85, 95, 50), rim_br=(255, 155, 165, 96),
            stroke_w=sw_pill, shadow_alpha=60, shadow_blur=5, shadow_dy=2, refract_shift=1,
        )

        ph = ImageTk.PhotoImage(dst.convert("RGB"))
        self._scene_photo = ph
        self._bg_photos = [ph]
        self.canvas.itemconfigure(self._canvas_bg_item, image=ph)
        self.canvas.coords(self._canvas_bg_item, 0, 0)

        # Layer order: bottom glass_scene -> starry sky_fx -> foreground text & pills
        self.canvas.tag_lower("sky_fx")
        self.canvas.tag_lower("glass_scene")

    def _pill_outline_pts(self, box):
        """生成光滑圆角胶囊悬停高光环坐标（用于轻量悬停动效）。"""
        import math
        x0, y0, x1, y1 = box
        r = min((x1 - x0) * 0.5, (y1 - y0) * 0.5)
        pts = []
        corners = (
            (x1 - r, y0 + r, -90, 0),
            (x1 - r, y1 - r, 0, 90),
            (x0 + r, y1 - r, 90, 180),
            (x0 + r, y0 + r, 180, 270),
        )
        for cx, cy, a0, a1 in corners:
            for k in range(6):
                ang = math.radians(a0 + (a1 - a0) * k / 5.0)
                pts.extend((cx + r * math.cos(ang), cy + r * math.sin(ang)))
        pts.extend((pts[0], pts[1]))
        return pts

    def _hit_test(self, event):
        cx = self.canvas.canvasx(event.x)
        cy = self.canvas.canvasy(event.y)
        for key, box, cmd, enabled in self._hit_regions:
            if enabled and box[0] <= cx <= box[2] and box[1] <= cy <= box[3]:
                return key, box, cmd
        return None, None, None

    def _on_stage_motion(self, event):
        key, box, _cmd = self._hit_test(event)
        if key is not None and box is not None:
            if key != self._hover_key:
                self._hover_key = key
                self.canvas.configure(cursor="hand2")
                pts = self._pill_outline_pts(box)
                self.canvas.coords(self._hover_rect, *pts)
                self.canvas.itemconfigure(self._hover_rect, state="normal")
                self.canvas.tag_raise(self._hover_rect)
            return

        if self._hover_key is not None:
            self._hover_key = None
            self.canvas.itemconfigure(self._hover_rect, state="hidden")
        self.canvas.configure(cursor="")

    def _on_stage_leave(self, _event):
        self._hover_key = None
        self.canvas.configure(cursor="")
        if self._hover_rect is not None:
            self.canvas.itemconfigure(self._hover_rect, state="hidden")

    def _on_stage_click(self, event):
        _key, _box, cmd = self._hit_test(event)
        if cmd is not None:
            cmd()

    def _resize_liquid_stage(self, event):
        self._stage_w = max(self._px(BASE_MIN_WIDTH), event.width)
        self._stage_h = max(self._px(BASE_MIN_HEIGHT), event.height)
        self._layout_stage_items()
        self._compose_scene()
        self._step_stage_fx(self._anim_phase)

    def _step_header_fx(self, phase):
        """克制而丝滑的顶栏玻璃高光扫掠 + 徽章微电弧 + 在线灯呼吸。"""
        import math
        hfx = self._header_fx
        geo = self._layout_geo
        if not hfx or not geo:
            return
        c = self.canvas
        hx0, hy0, hx1, hy1 = geo["hdr_box"]
        hw = hx1 - hx0
        # 顶栏玻璃边缘柔滑折射扫光（极克制的苹果液态光带）
        gw = max(self._px(110), hw * 0.16)
        gx0 = hx0 + self._px(24) + ((phase * 0.12) % 1.0) * max(10, hw - self._px(48) - gw)
        c.coords(hfx["hdr_glint"], gx0, hy0 + 1, gx0 + gw, hy0 + 1)

        ex, ey, er = hfx["ex"], hfx["ey"], hfx["er"]
        jit = math.sin(phase * 3.0) * er * 0.07
        rp = er * (1.14 + 0.12 * math.sin(phase * 1.8))
        c.coords(hfx["emb_ring"], ex - rp, ey - rp, ex + rp, ey + rp)
        c.coords(
            hfx["emb_arc"],
            ex - er * 0.48, ey + er * 0.34, ex - er * 0.12, ey + er * 0.04 + jit,
            ex + er * 0.04, ey + er * 0.20 - jit, ex + er * 0.18, ey - er * 0.16 + jit,
            ex + er * 0.48, ey - er * 0.34,
        )

        dx, dy = hfx["obs_dx"], hfx["obs_dy"]
        dr = self._px(4.2)
        rr = dr * (1.45 + 0.65 * (0.5 + 0.5 * math.sin(phase * 2.2)))
        c.coords(hfx["obs_dot"], dx - dr, dy - dr, dx + dr, dy + dr)
        c.coords(hfx["obs_ring"], dx - rr, dy - rr, dx + rr, dy + rr)

    def _step_stage_fx(self, phase):
        """丝滑克制的 Apple Liquid Glass 动态微光：旋转晶环 + 母排流光 + 玻璃管内柔弧 + 液态光珠。"""
        import math
        c = self.canvas
        hub = self._hub_fx
        if not hub or "cx" not in hub:
            return

        # 1. 左侧球形玻璃供电核旋转晶环 + 垂直母排光流
        deg1 = (phase * 22.0) % 360.0
        deg2 = (-phase * 32.0) % 360.0
        c.itemconfigure(hub["arc1"], start=deg1)
        c.itemconfigure(hub["arc2"], start=(deg1 + 180.0) % 360.0)
        c.itemconfigure(hub["arc3"], start=deg2)
        rx, rtop, rbot = hub["rail_x"], hub["rail_top"], hub["rail_bot"]
        seg = min(self._px(110), max(36, (rbot - rtop) * 0.22))
        y0 = rtop + ((phase * 0.14) % 1.0) * max(1, rbot - rtop - seg)
        c.coords(hub["rail_glow"], rx, y0, rx, y0 + seg)
        pr = max(2.2, self._px(3.0))
        c.coords(hub["rail_pulse"], rx - pr, y0 + seg * 0.5 - pr, rx + pr, y0 + seg * 0.5 + pr)

        # 1.5 动态星空微星轻柔闪烁 + 偶现细腻流星划过夜空
        bfx = self._bg_fx
        geo = self._layout_geo
        if bfx and geo:
            w, h = geo["w"], geo["h"]
            for item, xf, yf, r, ph in bfx.get("twinkle_stars", ()):
                sx, sy = xf * w, yf * h
                rr = r * (0.45 + 0.65 * (0.5 + 0.5 * math.sin(phase * 1.9 + ph)))
                c.coords(item, sx - rr, sy - rr, sx + rr, sy + rr)
            # 每隔几秒轻盈划过一道流星
            mt = (phase * 0.09) % 3.2
            if mt < 0.45:
                prog = mt / 0.45
                mx0 = w * (0.74 - 0.18 * prog)
                my0 = h * (0.36 + 0.16 * prog)
                tail = self._px(42) * math.sin(prog * math.pi)
                mx1, my1 = mx0 + tail * 1.25, my0 - tail * 0.88
                c.coords(bfx["meteor_line"], mx1, my1, mx0, my0)
                mr = self._px(2.2)
                c.coords(bfx["meteor_head"], mx0 - mr, my0 - mr, mx0 + mr, my0 + mr)
            else:
                c.coords(bfx["meteor_line"], -50, -50, -50, -50)
                c.coords(bfx["meteor_head"], -50, -50, -50, -50)

        # 2. 3D 玻璃熔断管内动态等离子熔丝 / 透明断口电极 + 流动光珠 + 状态灯呼吸
        for idx, (color, wd) in enumerate(zip(self._row_colors, self.row_widgets)):
            ry = wd["ry"]
            tx0, tx1, th = wd["tx0"], wd["tx1"], wd["th"]
            span = max(12.0, tx1 - tx0)
            er = wd["er"]
            if color == "green":
                amp = th * 0.22
                j1 = math.sin(phase * 4.4 + idx * 1.7) * amp * 0.55
                j2 = math.cos(phase * 5.2 + idx * 2.3) * amp * 0.55
                j3 = math.sin(phase * 3.8 + idx * 1.1) * amp * 0.45
                arc_pts = (
                    tx0, ry,
                    tx0 + span * 0.20, ry - amp * 0.35 + j1,
                    tx0 + span * 0.40, ry + amp * 0.42 - j2,
                    tx0 + span * 0.60, ry - amp * 0.40 + j3,
                    tx0 + span * 0.80, ry + amp * 0.32 - j1,
                    tx1, ry,
                )
                c.itemconfigure(wd["lead_l"], state="hidden")
                c.itemconfigure(wd["lead_r"], state="hidden")
                c.itemconfigure(wd["arc_glow"], state="normal")
                c.itemconfigure(wd["arc_core"], state="normal")
                c.coords(wd["arc_glow"], *arc_pts)
                c.coords(wd["arc_core"], *arc_pts)
                tr = max(2.2, self._px(2.6)) * (0.9 + 0.22 * math.sin(phase * 4.0 + idx))
                c.itemconfigure(wd["term_l"], state="normal")
                c.itemconfigure(wd["term_r"], state="normal")
                c.coords(wd["term_l"], tx0 - tr * 0.6, ry - tr, tx0 + tr * 1.4, ry + tr)
                c.coords(wd["term_r"], tx1 - tr * 1.4, ry - tr, tx1 + tr * 0.6, ry + tr)
                pulse = 0.5 + 0.5 * math.sin(phase * 2.6 + idx)
                c.itemconfigure(wd["led_halo"], outline="#6ee7b7" if pulse > 0.42 else "#134e4a")
                p1 = (phase * 0.52 + idx * 0.19) % 1.0
                p2 = (phase * 0.52 + idx * 0.19 + 0.33) % 1.0
                p3 = (phase * 0.52 + idx * 0.19 + 0.66) % 1.0
                x1 = wd["rail_x"] + p1 * (wd["f_x0"] - wd["rail_x"])
                x2 = wd["f_x1"] + p2 * (wd["r_x0"] - wd["f_x1"])
                x3 = wd["r_x1"] + p3 * (wd["card_x0"] - wd["r_x1"])
                c.coords(wd["e1"], x1 - er, ry - er, x1 + er, ry + er)
                c.coords(wd["e2"], x2 - er, ry - er, x2 + er, ry + er)
                c.coords(wd["e3"], x3 - er, ry - er, x3 + er, ry + er)
            elif color == "amber":
                c.itemconfigure(wd["lead_l"], state="normal", fill="#fbbf24")
                c.itemconfigure(wd["lead_r"], state="normal", fill="#fbbf24")
                c.coords(wd["lead_l"], tx0, ry, tx0 + span * 0.35, ry)
                c.coords(wd["lead_r"], tx1 - span * 0.35, ry, tx1, ry)
                c.itemconfigure(wd["term_l"], state="hidden")
                c.itemconfigure(wd["term_r"], state="hidden")
                c.itemconfigure(wd["arc_glow"], state="hidden")
                pulse = 0.5 + 0.5 * math.sin(phase * 4.8 + idx)
                if pulse > 0.45:
                    jit = math.sin(phase * 9.0 + idx) * th * 0.14
                    c.itemconfigure(wd["arc_core"], state="normal")
                    c.coords(wd["arc_core"], tx0 + span * 0.36, ry, tx0 + span * 0.50, ry + jit, tx1 - span * 0.36, ry)
                else:
                    c.itemconfigure(wd["arc_core"], state="hidden")
                p1 = (phase * 0.28 + idx * 0.2) % 1.0
                x1 = wd["rail_x"] + p1 * (wd["f_x0"] - wd["rail_x"])
                c.coords(wd["e1"], x1 - er, ry - er, x1 + er, ry + er)
                c.coords(wd["e2"], -20, -20, -20, -20)
                c.coords(wd["e3"], -20, -20, -20, -20)
            else:
                # 熔断/离线态：左右清晰金属断丝，中间透明玻璃腔直接透出深邃星空
                c.itemconfigure(wd["lead_l"], state="normal", fill="#60738d")
                c.itemconfigure(wd["lead_r"], state="normal", fill="#60738d")
                c.coords(wd["lead_l"], tx0, ry, tx0 + span * 0.30, ry - th * 0.04)
                c.coords(wd["lead_r"], tx1 - span * 0.30, ry + th * 0.04, tx1, ry)
                c.itemconfigure(wd["arc_glow"], state="hidden")
                c.itemconfigure(wd["arc_core"], state="hidden")
                c.itemconfigure(wd["term_l"], state="hidden")
                c.itemconfigure(wd["term_r"], state="hidden")
                c.coords(wd["e1"], -20, -20, -20, -20)
                c.coords(wd["e2"], -20, -20, -20, -20)
                c.coords(wd["e3"], -20, -20, -20, -20)

    def _animate_fx(self):
        self._anim_id = None
        if self.stop_event.is_set() or self.root is None:
            return
        try:
            state = self.root.state()
        except Exception:
            return
        if state in ("withdrawn", "iconic"):
            return
        self._anim_phase = (self._anim_phase + 0.085) % 6283.185
        try:
            self._step_header_fx(self._anim_phase)
            self._step_stage_fx(self._anim_phase)
        except Exception:
            return
        self._anim_id = self.root.after(42, self._animate_fx)

    def _ensure_anim_running(self):
        if self._anim_id is None and self.root is not None and not self.stop_event.is_set():
            self._anim_id = self.root.after(42, self._animate_fx)

    def _jump_to_instance(self, index):
        if not self.row_widgets or index < 0 or index >= len(self.row_widgets):
            return
        try:
            order = self._display_order or list(range(len(self.row_widgets)))
            slot = order.index(index)
            total = max(1.0, self._top_hdr_h + len(self.row_widgets) * self._row_h)
            self.canvas.yview_moveto(max(0.0, min(1.0, (slot * self._row_h) / total)))
        except Exception:
            pass

    def _scroll_wheel(self, event):
        self._wheel_delta += event.delta
        steps = int(self._wheel_delta / 120)
        if steps:
            self.canvas.yview_scroll(-steps, "units")
            self._wheel_delta -= steps * 120
        return "break"

    def _scroll_key(self, key):
        if key in ("Home", "End"):
            self.canvas.yview_moveto(0 if key == "Home" else 1)
        else:
            self.canvas.yview_scroll(-1 if key in ("Prior", "Up") else 1,
                                     "pages" if key in ("Prior", "Next") else "units")
        return "break"

    def _settle_layout(self):
        pass

    def _render(self):
        from datetime import datetime
        view = self.view
        observer = view["observer"]
        demo = "DEMO" in observer["label"] or "DEMO" in view["tooltip"]
        self._demo_mode = self._demo_mode or demo
        self.root.title(("DEMO · " if demo else "") + "AI保险丝")

        green_cnt = sum(1 for r in view["rows"] if r["color"] == "green")
        total_cnt = len(view["rows"])
        obs_col = "#e8fff0" if observer["ok"] else "#ffd7d5"
        dot_col = UI_STATUS["green"]["fg"] if observer["ok"] else UI_STATUS["red"]["fg"]
        obs_line = f"{green_cnt}/{total_cnt} 放行 · {observer['last_poll']}"
        self.observer_var.set(obs_line)
        c = self.canvas

        if self._header_fx:
            hfx = self._header_fx
            c.itemconfigure(hfx["obs_text"], text=obs_line, fill=obs_col)
            c.itemconfigure(hfx["obs_dot"], fill=dot_col)
            c.itemconfigure(hfx["obs_ring"], outline=dot_col)
            c.itemconfigure(hfx["demo_banner"], text="DEMO 离线演示 · 禁止真实启动" if self._demo_mode else "")
            for item, row in zip(hfx["ah_items"], view["rows"]):
                ck = row["color"]
                c.itemconfigure(item["dot"], fill=UI_STATUS[ck]["fg"])
                c.itemconfigure(item["txt"], fill="#ffffff" if ck == "green" else ("#fef3c7" if ck == "amber" else "#b8c7dc"))

        if self._hub_fx:
            c.itemconfigure(self._hub_fx["hub_count"], text=f"{green_cnt}/{total_cnt}")

        self._row_colors = [row["color"] for row in view["rows"]]
        rank = {"green": 0, "amber": 1, "red": 2}
        self._display_order = sorted(range(len(self._row_colors)), key=lambda i: (rank.get(self._row_colors[i], 2), i))

        for row, wd in zip(view["rows"], self.row_widgets):
            ck = row["color"]
            wd["brand"] = _detect_ai_brand(row.get("brand") or row.get("name"))
            st = UI_STATUS[ck]
            rail_col = st["trace"] if ck == "green" else ("#ff9f0a" if ck == "amber" else "#3a4d6b")
            c.itemconfigure(wd["t1"], fill=rail_col)
            c.itemconfigure(wd["t2"], fill=st["trace"] if ck == "green" else "#364866")
            c.itemconfigure(wd["t3"], fill=st["trace"] if ck == "green" else "#364866")
            if wd["direct_line"]:
                c.itemconfigure(wd["direct_line"], fill=st["trace"] if ck == "green" else "#364866")
            if wd.get("direct_line_r"):
                c.itemconfigure(wd["direct_line_r"], fill=st["trace"] if ck == "green" else "#364866")
            if ck == "green":
                c.itemconfigure(wd["arc_glow"], fill="#2dd4bf")
                c.itemconfigure(wd["arc_core"], fill="#f0fdff")
                if wd["relay_dot"]:
                    c.itemconfigure(wd["relay_dot"], fill="#30d158")
                c.itemconfigure(wd["relay_txt"], fill="#f0fdfa" if wd["has_transit"] else "#99f6e4")
                c.itemconfigure(wd["name_item"], text=row["name"], fill="#ffffff")
                c.itemconfigure(wd["node_item"], text=f"→  {row['node']}", fill="#d8ecff")
                c.itemconfigure(wd["hb_item"], text=row["heartbeat"], fill="#9fd0ee")
            elif ck == "amber":
                c.itemconfigure(wd["arc_glow"], fill="#b45309")
                c.itemconfigure(wd["arc_core"], fill="#fde047")
                if wd["relay_dot"]:
                    c.itemconfigure(wd["relay_dot"], fill="#ffd60a")
                c.itemconfigure(wd["relay_txt"], fill="#fef3c7")
                c.itemconfigure(wd["name_item"], text=row["name"], fill="#fffbeb")
                c.itemconfigure(wd["node_item"], text=f"×  {row['node']}" if row["node"] != "未确认" else "", fill="#fde68a")
                c.itemconfigure(wd["hb_item"], text="", fill="#fde68a")
            else:
                c.itemconfigure(wd["arc_glow"], fill="#15293b")
                c.itemconfigure(wd["arc_core"], fill="#2c4961")
                if wd["relay_dot"]:
                    c.itemconfigure(wd["relay_dot"], fill="#7c8fa8")
                c.itemconfigure(wd["relay_txt"], fill="#c2d1e5" if wd["has_transit"] else "#8ea2bd")
                c.itemconfigure(wd["name_item"], text=row["name"], fill="#e2eaf5")
                c.itemconfigure(wd["node_item"], text="", fill="#7f90aa")
                c.itemconfigure(wd["hb_item"], text="", fill="#7f90aa")

            c.itemconfigure(wd["led_dot"], fill=st["fg"])
            c.itemconfigure(wd["led_halo"], outline=st["halo"], state="normal" if ck in ("green", "amber") else "hidden")
            c.itemconfigure(wd["badge_txt"], text=st["tag"], fill=st["text"])

        self._refresh_start_buttons()
        self._layout_stage_items()
        self._compose_scene()
        self._step_header_fx(self._anim_phase)
        self._step_stage_fx(self._anim_phase)
        self.last_render = datetime.now().astimezone().isoformat(timespec="seconds")
        self._refresh_status()

    def _row_widget(self, instance_id):
        for wd in self.row_widgets:
            if wd["id"] == instance_id:
                return wd
        return None

    def _refresh_running_clients(self, force=False):
        if self._demo_mode:
            return
        now = time.monotonic()
        if not force and (now - self._last_client_scan) < 3.0:
            return
        self._last_client_scan = now
        try:
            from safe_launch import detect_running_clients
            self._running_clients = set(detect_running_clients())
        except Exception:
            pass

    def _refresh_start_buttons(self):
        demo_blocked = self._demo_mode and self._start_action is None
        for wd in self.row_widgets:
            instance_id = wd["id"]
            if wd["start_button"] is not None:
                is_busy = instance_id in self._start_busy
                is_running = (not self._demo_mode) and (instance_id in self._running_clients)
                disabled = demo_blocked or is_busy or is_running
                wd["start_button"].configure(state="disabled" if disabled else "normal")
                if wd["b_start_txt"] is not None:
                    if is_busy:
                        b_txt, b_fill = "启动中", "#93c5fd"
                    elif is_running:
                        b_txt, b_fill = "运行中", "#86efac"
                    elif disabled:
                        b_txt, b_fill = "启动", "#6b7b92"
                    else:
                        b_txt, b_fill = "启动", "#ffffff"
                    self.canvas.itemconfigure(wd["b_start_txt"], text=b_txt, fill=b_fill)
            for kind, action, tkey in (("details", self._details_action, "b_det_txt"), ("logs", self._logs_action, "b_log_txt")):
                btn = wd.get(kind + "_button")
                if btn is None:
                    continue
                d_sub = self._demo_mode and action is None
                btn.configure(state="disabled" if d_sub else "normal")
                if wd[tkey] is not None:
                    self.canvas.itemconfigure(wd[tkey], fill="#5c6c82" if d_sub else "#e2ecf8")

    def _request_frontend_info(self, kind, instance_id):
        if (kind not in ("details", "logs") or instance_id not in ROW_IDS
                or self.root is None or self.stop_event.is_set()):
            return
        wd = self.row_widgets[ROW_IDS.index(instance_id)]
        label = "环境详情" if kind == "details" else "查看日志"
        action = self._details_action if kind == "details" else self._logs_action
        if self._demo_mode and action is None:
            self.canvas.itemconfigure(wd["msg_item"], text=f"{label}：DEMO 禁止读取生产", fill=MUTED)
            return
        try:
            if action is not None:
                action(instance_id)
            else:
                import frontend_details
                opener = frontend_details.open_details if kind == "details" else frontend_details.open_logs
                opener(self.root, instance_id)
        except Exception as error:
            self.canvas.itemconfigure(wd["msg_item"], text=f"{label}：暂不可用（{type(error).__name__}）", fill=UI_STATUS["red"]["fg"])

    def _request_start(self, instance_id):
        wd = self._row_widget(instance_id)
        if (wd is None or wd["start_button"] is None or self.root is None or self.stop_event.is_set()
                or instance_id in self._start_busy):
            return
        if (not self._demo_mode) and (instance_id in self._running_clients):
            self._refresh_start_buttons()
            return
        if self._demo_mode and self._start_action is None:
            self.canvas.itemconfigure(wd["msg_item"], text="DEMO 禁止真实启动", fill=MUTED)
            self._refresh_start_buttons()
            return
        self._start_busy.add(instance_id)
        self.canvas.itemconfigure(wd["msg_item"], text="正在执行合规安全预检与启动…", fill=CYAN)
        self._refresh_start_buttons()
        self._layout_stage_items()
        self._compose_scene()
        try:
            threading.Thread(target=_start_worker,
                             args=(self._start_action if self._start_action is not None else _default_start_action,
                                   instance_id, self._start_results),
                             name=f"fuse-safe-start-{instance_id}", daemon=True).start()
        except Exception as error:
            self._start_results.put((instance_id, {"status": "unknown", "message": f"无法提交请求：{type(error).__name__}"}))
            self._drain_start_results()

    def _drain_start_results(self):
        labels = {"started": "已启动", "already_running": "已在运行",
                  "blocked": "预检拒绝", "unknown": "结果未知", "busy": "忙碌"}
        changed = False
        while True:
            try:
                instance_id, result = self._start_results.get_nowait()
            except queue.Empty:
                break
            changed = True
            self._start_busy.discard(instance_id)
            wd = self._row_widget(instance_id)
            if wd is not None:
                self.canvas.itemconfigure(
                    wd["msg_item"],
                    text=f"安全启动：{labels[result['status']]} · {result['message']}",
                    fill=UI_STATUS["red"]["fg"] if result["status"] in ("blocked", "unknown") else UI_STATUS["green"]["fg"],
                )
        if changed:
            self._refresh_running_clients(force=True)
            self._refresh_start_buttons()
            self._layout_stage_items()
            self._compose_scene()
        else:
            self._refresh_start_buttons()

    def _refresh_status(self):
        synced = (self.tray is not None and self.tray.registered
                  and self.tray.applied_colors == [r['color'] for r in self.view['rows']]
                  and self.tray.applied_tooltip == compose_tooltip(self.view))
        if synced:
            text = ""
        else:
            text = "托盘更新失败：请以面板状态为准"
            if self.tray is not None and self.tray.last_error:
                text += f"（{self.tray.last_error}）"
        st_fg = MUTED if synced else UI_STATUS["red"]["fg"]
        self.status_label.configure(fg=st_fg)
        if self.runtime_error:
            text = (text + " · " if text else "") + str(self.runtime_error)
        self.status_var.set(text)
        if self._header_fx and "foot_status" in self._header_fx and self.canvas is not None:
            self.canvas.itemconfigure(self._header_fx["foot_status"], text=text, fill=st_fg)

    def _write_runtime(self):
        if self.runtime_path is None:
            return
        hwnd = 0
        if self.root is not None:
            import win32gui
            inner = self.root.winfo_id()
            hwnd = win32gui.GetParent(inner) or inner
        snapshot = {"pid": os.getpid(), "hwnd": hwnd,
                    "message_hwnd": self.tray.hwnd if self.tray is not None else 0,
                    # 清晰度自证字段：供后续复核，不是健康判据
                    "dpi_awareness": self.dpi_awareness,
                    "ui_dpi": int(round(self.ui_dpi)),
                    "ui_scale": round(self.ui_scale, 3),
                    "tray_icon_size": self.tray_icon_size,
                    "show_maximized": bool(self.show_maximized),
                    "app_user_model_id": self.app_user_model_id,
                    "tray_registered": bool(self.tray is not None and self.tray.registered),
                    "view": self.view, "last_render": self.last_render}
        if self.tray is not None:
            snapshot['tray'] = {
                'in_sync': bool(self.tray.registered
                    and self.tray.applied_colors == [r['color'] for r in self.view['rows']]
                    and self.tray.applied_tooltip == compose_tooltip(self.view)),
                'applied_colors': self.tray.applied_colors,
                'applied_tooltip': self.tray.applied_tooltip,
                'applied_at': self.tray.applied_at,
                'last_error': self.tray.last_error,
                'icon_handle': self.tray.hicon,
            }
        else:
            snapshot['tray'] = {'in_sync': False}
        snapshot['scroll'] = {}
        if self.root is not None:
            total_h = int(self._top_hdr_h + len(self.row_widgets) * self._row_h)
            snapshot['scroll'] = {
                'yview': list(self.canvas.yview()),
                'viewport_height': self.canvas.winfo_height(),
                'content_height': total_h,
                'wheel_target_hwnd': self.canvas.winfo_id(),
                'key_target_hwnd': self.root.winfo_id(),
                'd_bottom': self.canvas.winfo_rooty() + total_h,
                'viewport_bottom': self.canvas.winfo_rooty() + self.canvas.winfo_height(),
            }
        try:
            # Exactly the supplied path: no default log, temp sibling or mkdir.
            self.runtime_path.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
            self.runtime_error = None
        except (OSError, ValueError) as error:
            self.runtime_error = type(error).__name__

    def _tick(self):
        if self.stop_event.is_set():
            return
        self.view = self.consumer.poll()
        self._pulse = not self._pulse
        if self.tray is not None and self.tray.hwnd:
            try:
                self.tray.update(self.view, pulse=self._pulse)
            except Exception as error:
                self.tray.registered = False
                self.tray.last_error = type(error).__name__
            if not self.tray.registered and self.root.state() == 'withdrawn':
                # Surface only our hidden panel once; a cached Shell icon must
                # never be the user's sole visible source after update failure.
                # Do not steal focus or repeatedly raise an already shown UI.
                self.root.deiconify()
        self._refresh_running_clients()
        self._render()
        self._write_runtime()
        self._refresh_status()
        self._tick_id = self.root.after(1000, self._tick)

    def _hide(self):
        # Do not strand the user if Explorer registration failed.
        if self.tray is not None and self.tray.registered:
            if self._anim_id is not None:
                try:
                    self.root.after_cancel(self._anim_id)
                except Exception:
                    pass
                self._anim_id = None
            self.root.withdraw()
        else:
            self.root.deiconify()
            self._refresh_status()
            self._ensure_anim_running()

    def end_show(self):
        """显示面板。窗口逻辑尺寸顶到屏幕上限时改为最大化，避免贴边与内容裁切。"""
        if self.show_maximized:
            self.root.state("zoomed")
        else:
            self.root.deiconify()
        self.root.lift()
        self.root.focus_set()
        self._ensure_anim_running()

    def _pump_requests(self):
        # Tk's loop does not reliably dispatch messages for the separate Win32
        # tray HWND. Pump this UI thread explicitly, including ShowPanel and
        # TaskbarCreated, before consuming thread-safe request events.
        if self.tray is not None and self.tray.hwnd:
            self.tray.gui.PumpWaitingMessages()
        if self.stop_event.is_set():
            self.root.quit()
            return
        self._drain_start_results()
        if self.show_requested.is_set():
            self.show_requested.clear()
            self.end_show()
        if self._anim_id is None and self.root is not None:
            try:
                if self.root.state() not in ("withdrawn", "iconic"):
                    self._ensure_anim_running()
            except Exception:
                pass
        self._pump_id = self.root.after(100, self._pump_requests)

    def run(self):
        """Run only this UI; collector lifetime is the parent's daemon thread."""
        import tkinter as tk
        if self.root is not None:
            raise RuntimeError("同一个 MonitorApp 不能重复 run")
        if self.stop_event.is_set():
            return
        self._started_at = time.monotonic()
        self._pulse = False
        self._tick_id = self._pump_id = None
        # 必须在建立任何窗口之前声明 DPI 感知与独立 AppUserModelID；进程级设置，晚于此无效。
        self.dpi_awareness = enable_per_monitor_dpi()
        app_id = "ProxyFuseMonitor.Observer.DEMO" if self._demo_mode else APP_USER_MODEL_ID
        if set_process_app_user_model_id(app_id):
            self.app_user_model_id = app_id
        self.tray_icon_size = tray_icon_size()
        self.root = tk.Tk()
        self.root.withdraw()
        try:
            self._build_window()
            self.root.update_idletasks()
            try:
                import win32gui
                top_hwnd = win32gui.GetParent(self.root.winfo_id()) or self.root.winfo_id()
                root_dir = Path(__file__).resolve().parents[1]
                relaunch = None if self._demo_mode else _window_relaunch_command(root_dir)
                self._window_hicons = apply_window_taskbar_identity(
                    top_hwnd,
                    root_dir / "monitor.ico",
                    app_id=app_id,
                    display_name="DEMO AI保险丝" if self._demo_mode else "AI保险丝",
                    relaunch_command=relaunch,
                )
                apply_dark_titlebar(top_hwnd)
            except Exception:
                self._window_hicons = ()
            self.tray = Win32Tray(self.request_show, self.stop_event.set)
            self.tray.icon_size = self.tray_icon_size
            try:
                self.tray.start(self.view)
            except Exception as error:
                self.tray.registered = False
                self.tray.last_error = type(error).__name__
            self._tick()
            if not self.start_hidden or not self.tray.registered:
                self.end_show()
            self._pump_requests()
            self.root.mainloop()
        finally:
            self.stop_event.set()
            for timer in (self._tick_id, self._pump_id):
                if timer is not None:
                    try:
                        self.root.after_cancel(timer)
                    except tk.TclError:
                        pass
            # Each Tk owns an interpreter, but pending Tcl timers can outlive
            # widget commands when several bounded UIs run in one process.
            # Cancel all timers of this interpreter, not any external window.
            for timer in self.root.tk.call("after", "info"):
                try:
                    self.root.after_cancel(timer)
                except tk.TclError:
                    pass
            try:
                if self.tray is not None:
                    self.tray.close()
            finally:
                try:
                    import win32gui
                    top_hwnd = win32gui.GetParent(self.root.winfo_id()) or self.root.winfo_id()
                    clear_window_taskbar_identity(top_hwnd)
                except Exception:
                    pass
                try:
                    self.root.destroy()
                finally:
                    for handle in self._window_hicons:
                        try:
                            import win32gui
                            win32gui.DestroyIcon(handle)
                        except Exception:
                            pass
                    self._window_hicons = ()
                    self.root = None
                    self._write_runtime()


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="四套保险丝监控只读；按规范安全启动按钮仅请求原安全预检")
    parser.add_argument("--state", required=True, help="父控只读状态 JSON")
    parser.add_argument("--runtime", default=None, help="可选：仅写自身验收 JSON 的精确路径")
    parser.add_argument("--start-hidden", "--hidden", action="store_true", help="托盘成功登记后隐藏面板")
    args = parser.parse_args(argv)
    MonitorApp(args.state, args.runtime, start_hidden=args.start_hidden).run()


if __name__ == "__main__":
    main()
