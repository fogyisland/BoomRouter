# -*- coding: utf-8 -*-
"""生成 BOOMRouter 桌面端应用图标 br-icon.ico。

设计：见 `scripts/logo.py`（渐变圆角底 + 白色路由箭头 + 琥珀星芒），
与 Android 图标共用同一套绘制代码。
输出为 32 位 BGRA 原始帧（不使用 PNG 帧压缩），便于 Rust 侧用极小解析器读取。

用法：python scripts/gen_desktop_icon.py
输出：crates/br-desktop/assets/br-icon.ico
（WPF 桌面端用的 app.ico 由脚本同步复制一份）
"""

import struct
import sys
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent))
import logo  # noqa: E402

MASTER = 256
# 输出的帧尺寸（从大到小）。
SIZES = [256, 128, 64, 48, 32, 24, 16]

REPO = Path(__file__).resolve().parent.parent
OUTPUT = REPO / "crates" / "br-desktop" / "assets" / "br-icon.ico"
WPF_OUTPUT = REPO / "wpf" / "BOOMRouter.Desktop" / "app.ico"


def bmp_frame(image: Image.Image) -> bytes:
    """把单帧编码成 ICO 的 BMP 图像（BITMAPINFOHEADER + 自底向上 BGRA + AND 掩码）。"""
    size = image.width
    pixels = image.load()
    # XOR 数据：自底向上逐行，BGRA。
    xor = bytearray(size * size * 4)
    index = 0
    for y in range(size - 1, -1, -1):
        for x in range(size):
            r, g, b, a = pixels[x, y]
            xor[index : index + 4] = bytes((b, g, r, a))
            index += 4
    # AND 掩码：每行按 32 位对齐（(w+31)//32*4 字节），全 0（alpha 已在 BGRA 中）。
    mask_stride = ((size + 31) // 32) * 4
    and_mask = bytes(mask_stride * size)
    header = struct.pack(
        "<IiiHHIIiiII",
        40,            # biSize
        size,          # biWidth
        size * 2,      # biHeight（XOR + AND 两倍高）
        1,             # biPlanes
        32,            # biBitCount
        0,             # biCompression = BI_RGB
        size * size * 4 + len(and_mask),  # biSizeImage
        0, 0, 0, 0,    # 分辨率 / 颜色表
    )
    return header + bytes(xor) + and_mask


def write_ico(master: Image.Image, path: Path) -> None:
    """按 ICO 目录 + 原始 BMP 帧写出多尺寸图标。"""
    frames = []
    for size in SIZES:
        if size == MASTER:
            frame_img = master
        else:
            frame_img = master.resize((size, size), Image.LANCZOS)
        frames.append((size, bmp_frame(frame_img)))

    entry_count = len(frames)
    header = struct.pack("<HHH", 0, 1, entry_count)
    entries = bytearray()
    body = bytearray()
    # 目录紧跟 ICONDIR，图像数据从目录之后开始。
    offset = 6 + 16 * entry_count
    for size, data in frames:
        # 256 以 0 表示（ICO 规范）。
        size_byte = 0 if size >= 256 else size
        entries += struct.pack(
            "<BBBBHHII",
            size_byte, size_byte, 0, 0,
            1, 32,
            len(data),
            offset,
        )
        body += data
        offset += len(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + bytes(entries) + bytes(body))
    print(f"written {path} ({path.stat().st_size} bytes, {entry_count} frames)")


def main() -> None:
    master = logo.full_icon(MASTER)
    write_ico(master, OUTPUT)
    # WPF 桌面端使用同一份图标（csproj 的 ApplicationIcon 指向它）。
    WPF_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    WPF_OUTPUT.write_bytes(OUTPUT.read_bytes())
    print(f"copied  {WPF_OUTPUT}")


if __name__ == "__main__":
    main()
