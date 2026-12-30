# -*- coding: utf-8 -*-
"""生成 BOOMRouter Android 应用图标（与桌面端图标同一套设计，见 `scripts/logo.py`）。

Android 需要的形态：
- **旧版图标**（API 25 及以下）：整张圆角方块图 → `res/mipmap-*/ic_launcher.png`，
  以及圆形版 → `res/mipmap-*/ic_launcher_round.png`；
- **自适应图标**（API 26+）：背景层（渐变）+ 前景层（路由箭头 + 星芒）→
  `res/drawable/ic_launcher_background.xml` + `res/mipmap-*/ic_launcher_foreground.png`
  + `res/mipmap-anydpi-v26/ic_launcher.xml`；Android 13+ 主题图标另配单色层
  `res/mipmap-*/ic_launcher_monochrome.png`；
- **通知栏小图标**：纯白剪影 → `res/drawable-*/ic_stat_logo.png`。

用法：python scripts/gen_android_icon.py
输出：android/app/src/main/res/mipmap-*/ic_launcher*.png 等
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import logo  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
RES = REPO / "android" / "app" / "src" / "main" / "res"

# 旧版图标的密度 → 边长（px，48dp）。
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

# 通知栏小图标的密度 → 边长（px，24dp）。
STAT_DENSITIES = {
    "mdpi": 24,
    "hdpi": 36,
    "xhdpi": 48,
    "xxhdpi": 72,
    "xxxhdpi": 96,
}

# 自适应图标背景层：与位图图标同一条斜向三色渐变（108×108 viewport）。
BACKGROUND_XML = """<?xml version="1.0" encoding="utf-8"?>
<!-- 自适应图标背景层：与桌面端图标同一套斜向三色渐变（青 → 蓝 → 紫）。 -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path android:pathData="M0,0h108v108h-108z">
        <aapt:attr name="android:fillColor">
            <gradient
                android:startX="0"
                android:startY="0"
                android:endX="108"
                android:endY="108"
                android:type="linear">
                <item android:offset="0" android:color="#FF00C2FF" />
                <item android:offset="0.5" android:color="#FF2F6BFF" />
                <item android:offset="1" android:color="#FF6D28D9" />
            </gradient>
        </aapt:attr>
    </path>
</vector>
"""

ADAPTIVE_XML = """<?xml version="1.0" encoding="utf-8"?>
<!-- 自适应图标（API 26+）：渐变背景 + 路由箭头前景。 -->
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background" />
    <foreground android:drawable="@mipmap/ic_launcher_foreground" />
    <monochrome android:drawable="@mipmap/ic_launcher_monochrome" />
</adaptive-icon>
"""


def write_legacy_icons() -> None:
    for density, size in LEGACY_DENSITIES.items():
        folder = RES / f"mipmap-{density}"
        folder.mkdir(parents=True, exist_ok=True)
        plain = folder / "ic_launcher.png"
        logo.full_icon(size).save(plain)
        print(f"written {plain}")
        round_path = folder / "ic_launcher_round.png"
        logo.round_icon(size).save(round_path)
        print(f"written {round_path}")


def write_foreground_icons() -> None:
    for density, size in FOREGROUND_DENSITIES.items():
        target = RES / f"mipmap-{density}" / "ic_launcher_foreground.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        logo.foreground(size).save(target)
        print(f"written {target}")


def write_monochrome_icons() -> None:
    """Android 13+ 主题图标用的单色图层（与前景同尺寸、同安全区）。"""
    for density, size in FOREGROUND_DENSITIES.items():
        target = RES / f"mipmap-{density}" / "ic_launcher_monochrome.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        logo.monochrome(size, scale=logo.ADAPTIVE_SCALE).save(target)
        print(f"written {target}")


def write_stat_icons() -> None:
    for density, size in STAT_DENSITIES.items():
        target = RES / f"drawable-{density}" / "ic_stat_logo.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        logo.monochrome(size).save(target)
        print(f"written {target}")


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
    write_monochrome_icons()
    write_stat_icons()
    write_adaptive_resources()


if __name__ == "__main__":
    main()
