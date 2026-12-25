# -*- coding: utf-8 -*-
"""生成 BoomingRouter 桌面端应用图标 br-icon.ico。

设计：深色圆角方块底 + 青色广播信号（中心圆点 + 两道上弧），32 位 BGRA 原始帧。
ICO 结构手工构造（不使用 PNG 帧压缩），便于 Rust 侧用极小解析器读取。

用法：python scripts/gen_desktop_icon.py
输出：crates/br-desktop/assets/br-icon.ico
"""

import struct
from pathlib import Path

from PIL import Image, ImageDraw

# 画布超采样倍数（4x 抗锯齿）。
SS = 4
MASTER = 256
CANVAS = MASTER * SS

# 输出的帧尺寸（从大到小）。
SIZES = [256, 128, 64, 48, 32, 24, 16]

# 配色（RGB）。
BG_TOP = (0x14, 0x24, 0x38)
BG_BOTTOM = (0x0B, 0x1A, 0x2A)
CYAN_BRIGHT = (0x4F, 0xC3, 0xF7)
CYAN_MAIN = (0x29, 0xB6, 0xF6)

OUTPUT = Path(__file__).resolve().parent.parent / "crates" / "br-desktop" / "assets" / "br-icon.ico"


def build_master() -> Image.Image:
    """绘制 256 主图标（内部以 CANVAS 尺寸绘制后缩回）。"""
    img = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # 背景圆角方块 + 垂直渐变（逐行矩形近似）。
    margin = 16 * SS
    radius = 56 * SS
    top, bottom = margin, CANVAS - margin
    for y in range(top, bottom):
        t = (y - top) / max(1, bottom - top)
        color = tuple(int(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOTTOM)) + (255,)
        draw.line([(margin, y), (CANVAS - margin, y)], fill=color)
    # 用遮罩把渐变裁成圆角。
    mask = Image.new("L", (CANVAS, CANVAS), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [margin, top, CANVAS - margin, bottom], radius=radius, fill=255
    )
    img.putalpha(mask)

    # 广播信号：中心圆点 + 两道上弧（PIL 角度 0°=三点钟方向，正上方为 270°）。
    cx, cy = CANVAS // 2, int(CANVAS * 0.62)
    dot_r = 13 * SS
    draw.ellipse(
        [cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r],
        fill=CYAN_BRIGHT + (255,),
    )
    for radius, width, color in (
        (26 * SS, 12 * SS, CYAN_MAIN),
        (43 * SS, 10 * SS, CYAN_BRIGHT),
    ):
        draw.arc(
            [cx - radius, cy - radius, cx + radius, cy + radius],
            start=220,
            end=320,
            fill=color + (255,),
            width=width,
        )

    return img.resize((MASTER, MASTER), Image.LANCZOS)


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
    write_ico(build_master(), OUTPUT)


if __name__ == "__main__":
    main()
