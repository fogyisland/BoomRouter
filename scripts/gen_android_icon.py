# -*- coding: utf-8 -*-
"""生成 BOOMRouter Android 应用图标（与桌面端图标同一套设计）。

桌面端图标是「深色圆角方块底 + 青色广播信号」，见 `scripts/gen_desktop_icon.py`。
Android 需要两种形态：

- **旧版图标**（API 25 及以下）：整张圆角方块图 → `res/mipmap-*/ic_launcher.png`；
- **自适应图标**（API 26+）：背景层（渐变）+ 前景层（广播信号）→
  `res/drawable/ic_launcher_background.xml` + `res/mipmap-*/ic_launcher_foreground.png`
  + `res/mipmap-anydpi-v26/ic_launcher.xml`。

用法：python scripts/gen_android_icon.py
输出：android/app/src/main/res/mipmap-*/ic_launcher.png 等
"""

from pathlib import Path

from PIL import Image, ImageDraw

# 与 gen_desktop_icon.py 保持一致的配色（RGB）。
BG_TOP = (0x14, 0x24, 0x38)
BG_BOTTOM = (0x0B, 0x1A, 0x2A)
CYAN_BRIGHT = (0x4F, 0xC3, 0xF7)
CYAN_MAIN = (0x29, 0xB6, 0xF6)

# 画布超采样倍数（4x 抗锯齿）。
SS = 4

REPO = Path(__file__).resolve().parent.parent
RES = REPO / "android" / "app" / "src" / "main" / "res"

# 旧版图标的密度 → 边长（px）。
LEGACY_DENSITIES = {
    "mdpi": 48,
    "hdpi": 72,
    "xhdpi": 96,
    "xxhdpi": 144,
    "xxxhdpi": 192,
}

# 自适应前景层的密度 → 画布边长（px，108dp 画布）。
FOREGROUND_DENSITIES = {
    "mdpi": 108,
    "hdpi": 162,
    "xhdpi": 216,
    "xxhdpi": 324,
    "xxxhdpi": 432,
}


def draw_background(size: int) -> Image.Image:
    """圆角方块底 + 垂直渐变。"""
    canvas = size * SS
    img = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    margin = 16 * SS
    radius = 56 * SS
    top, bottom = margin, canvas - margin
    for y in range(top, bottom):
        t = (y - top) / max(1, bottom - top)
        color = tuple(int(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOTTOM)) + (255,)
        draw.line([(margin, y), (canvas - margin, y)], fill=color)
    mask = Image.new("L", (canvas, canvas), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [margin, top, canvas - margin, bottom], radius=radius, fill=255
    )
    img.putalpha(mask)
    return img.resize((size, size), Image.LANCZOS)


def draw_signal(size: int, centered: bool) -> Image.Image:
    """广播信号：中心圆点 + 两道上弧（透明底）。

    `centered=True` 时把图形摆到画布中心（自适应图标的前景层要求居中）。
    """
    canvas = size * SS
    img = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    if centered:
        # 自适应前景：图形控制在画布中间 ~60% 的区域内（系统会再裁掉边缘）。
        cx = canvas // 2
        cy = canvas // 2
        dot_r = 11 * SS
        arc_radii = ((24 * SS, 12 * SS, CYAN_MAIN), (40 * SS, 10 * SS, CYAN_BRIGHT))
    else:
        cx = canvas // 2
        cy = int(canvas * 0.62)
        dot_r = 13 * SS
        arc_radii = ((26 * SS, 12 * SS, CYAN_MAIN), (43 * SS, 10 * SS, CYAN_BRIGHT))

    draw.ellipse(
        [cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r],
        fill=CYAN_BRIGHT + (255,),
    )
    for radius, width, color in arc_radii:
        draw.arc(
            [cx - radius, cy - radius, cx + radius, cy + radius],
            start=220,
            end=320,
            fill=color + (255,),
            width=width,
        )
    return img.resize((size, size), Image.LANCZOS)


def write_legacy_icons() -> None:
    for density, size in LEGACY_DENSITIES.items():
        target = RES / f"mipmap-{density}" / "ic_launcher.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        background = draw_background(size)
        signal = draw_signal(size, centered=False)
        # 信号画在圆角底之内（桌面端就是这个样子）。
        background.alpha_composite(signal)
        background.save(target)
        print(f"written {target}")


def write_foreground_icons() -> None:
    for density, size in FOREGROUND_DENSITIES.items():
        target = RES / f"mipmap-{density}" / "ic_launcher_foreground.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        draw_signal(size, centered=True).save(target)
        print(f"written {target}")


BACKGROUND_XML = """<?xml version="1.0" encoding="utf-8"?>
<!-- 自适应图标背景层：与桌面端图标同一套深蓝渐变。 -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path android:pathData="M0,0h108v108h-108z">
        <aapt:attr xmlns:aapt="http://schemas.android.com/aapt" name="android:fillColor">
            <gradient
                android:startX="0"
                android:startY="0"
                android:endX="0"
                android:endY="108"
                android:type="linear">
                <item android:offset="0" android:color="#FF142438" />
                <item android:offset="1" android:color="#FF0B1A2A" />
            </gradient>
        </aapt:attr>
    </path>
</vector>
"""

ADAPTIVE_XML = """<?xml version="1.0" encoding="utf-8"?>
<!-- 自适应图标（API 26+）：背景渐变 + 前景广播信号。 -->
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background" />
    <foreground android:drawable="@mipmap/ic_launcher_foreground" />
    <monochrome android:drawable="@mipmap/ic_launcher_foreground" />
</adaptive-icon>
"""


def write_adaptive_resources() -> None:
    background = RES / "drawable" / "ic_launcher_background.xml"
    background.parent.mkdir(parents=True, exist_ok=True)
    background.write_text(BACKGROUND_XML, encoding="utf-8")
    print(f"written {background}")

    anydpi = RES / "mipmap-anydpi-v26"
    anydpi.mkdir(parents=True, exist_ok=True)
    for name in ("ic_launcher.xml", "ic_launcher_round.xml"):
        path = anydpi / name
        path.write_text(ADAPTIVE_XML, encoding="utf-8")
        print(f"written {path}")


def main() -> None:
    write_legacy_icons()
    write_foreground_icons()
    write_adaptive_resources()


if __name__ == "__main__":
    main()
