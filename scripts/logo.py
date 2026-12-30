# -*- coding: utf-8 -*-
"""BOOMRouter 品牌 Logo 的共享绘制模块（桌面端 ICO 与 Android 图标同一套设计）。

设计（v2）：
- 圆角方块底 + 三色斜向渐变（青 #00C2FF → 蓝 #2F6BFF → 紫 #6D28D9），
  高饱和、明暗背景上都醒目；
- 白色「多路汇聚 → 加速转发」路由箭头：左侧三条带节点的支路汇入中心节点，
  向右输出实心粗箭头 —— 对应程序「多路流量经代理节点路由转发」的核心功能；
- 右上角琥珀色四芒星（#FFB020）：呼应产品名 BOOM，作为暖色视觉焦点，
  即使缩到 16px 也保留一个可辨识的对比点。

几何定义在 256×256 设计空间内（外接框中心 (136.5, 117.5)），绘制时按
`scale` 以画布中心等比缩放，可同时满足：
- 旧版图标（整块圆角底）：`full_icon`；
- Android 自适应图标前景层：`foreground`（内容落在中央安全圆内）；
- Android 通知栏小图标：`monochrome`（纯白剪影）；
- 浏览器标签页 favicon：`svg_icon`。

用法：被 `scripts/gen_desktop_icon.py` 与 `scripts/gen_android_icon.py` 引用。
"""

import math
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

# 超采样倍数（4x 抗锯齿）。
SS = 4
# 设计空间边长。
DESIGN = 256.0
# 圆角方块底：外边距与圆角半径（设计空间单位）。
MARGIN = 8.0
RADIUS = 58.0

# 底色渐变（t, rgb）：斜向 0→1。
TILE_STOPS = (
    (0.0, (0x00, 0xC2, 0xFF)),
    (0.5, (0x2F, 0x6B, 0xFF)),
    (1.0, (0x6D, 0x28, 0xD9)),
)
# 主图形与星芒颜色（RGBA）。
MARK_COLOR = (255, 255, 255, 255)
SPARK_COLOR = (0xFF, 0xB0, 0x20, 255)

# ── 图形几何（256 设计空间原始坐标，居中处理交给 BBOX_CENTER）──────────────
# 左侧三条支路的端点（节点）与汇合节点。
NODE_X = 60.0
NODE_R = 15.0
NODE_YS = (70.0, 128.0, 186.0)
MERGE = (102.0, 128.0)
MERGE_R = 20.0
# 支路线宽 / 输出主轴线宽。
BRANCH_W = 20.0
SHAFT_W = 21.0
# 实心圆角三角箭头。
ARROW_BASE = 150.0
ARROW_TIP = 228.0
ARROW_HALF_H = 48.0
ARROW_CORNER = 7.0
# 右上角四芒星。
SPARK_CENTER = (200.0, 56.0)
SPARK_RADIUS = 22.0
SPARK_CORE = 6.0
# 整个图形外接框中心（含星芒与节点外沿），用于把图形精确摆到画布中心。
BBOX_CENTER = (136.5, 117.5)

# 旧版图标（整块圆角底）与自适应前景层的缩放系数。
# 自适应前景：最大半径 104.9 × 0.72 ≈ 75.5 < 78（66dp 安全圆），任何裁剪形状都不缺角。
LEGACY_SCALE = 1.0
ADAPTIVE_SCALE = 0.72
# 通知栏小图标：图形本身已留白边，按 1.0 居中即可。
STAT_SCALE = 1.0

REPO = Path(__file__).resolve().parent.parent


def _sample(stops, t: float):
    """在渐变色标中按 t∈[0,1] 线性取色。"""
    for i in range(len(stops) - 1):
        t0, c0 = stops[i]
        t1, c1 = stops[i + 1]
        if t <= t1:
            u = (t - t0) / max(1e-6, t1 - t0)
            return tuple(int(round(a + (b - a) * u)) for a, b in zip(c0, c1))
    return stops[-1][1]


def _draw_tile(canvas: int) -> Image.Image:
    """圆角方块底 + 斜向三色渐变（RGBA，圆角外透明）。"""
    low = 128
    grad = Image.new("RGB", (low, low))
    px = grad.load()
    for y in range(low):
        for x in range(low):
            t = (x + y) / (2.0 * (low - 1))
            px[x, y] = _sample(TILE_STOPS, t)
    grad = grad.resize((canvas, canvas), Image.LANCZOS).convert("RGBA")
    mask = Image.new("L", (canvas, canvas), 0)
    k = canvas / DESIGN
    ImageDraw.Draw(mask).rounded_rectangle(
        [MARGIN * k, MARGIN * k, canvas - MARGIN * k, canvas - MARGIN * k],
        radius=RADIUS * k,
        fill=255,
    )
    grad.putalpha(mask)
    return grad


def _draw_mark(layer: Image.Image, scale: float, mark_color, spark_color) -> None:
    """在透明图层上绘制路由箭头 + 星芒（按 `scale` 以画布中心缩放）。"""
    canvas = layer.width
    k = canvas / DESIGN
    draw = ImageDraw.Draw(layer)

    def pt(x: float, y: float):
        return (
            (128.0 + (x - BBOX_CENTER[0]) * scale) * k,
            (128.0 + (y - BBOX_CENTER[1]) * scale) * k,
        )

    def rpx(r: float) -> float:
        return r * scale * k

    # 三条支路：左侧节点 → 汇合节点。
    branch_w = max(1, int(round(rpx(BRANCH_W))))
    for y in NODE_YS:
        draw.line([pt(NODE_X, y), pt(*MERGE)], fill=mark_color, width=branch_w)
    # 左侧节点与汇合节点。
    for y in NODE_YS:
        cx, cy = pt(NODE_X, y)
        r = rpx(NODE_R)
        draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=mark_color)
    cx, cy = pt(*MERGE)
    r = rpx(MERGE_R)
    draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=mark_color)
    # 输出主轴。
    shaft_w = max(1, int(round(rpx(SHAFT_W))))
    draw.line([pt(*MERGE), pt(ARROW_BASE + 4, 128.0)], fill=mark_color, width=shaft_w)
    # 实心圆角三角箭头：填充 + 圆角描边 + 顶点圆帽。
    tri = [
        pt(ARROW_BASE, 128.0 - ARROW_HALF_H),
        pt(ARROW_TIP, 128.0),
        pt(ARROW_BASE, 128.0 + ARROW_HALF_H),
    ]
    draw.polygon(tri, fill=mark_color)
    corner = max(1, int(round(rpx(ARROW_CORNER))))
    for i in range(3):
        draw.line([tri[i], tri[(i + 1) % 3]], fill=mark_color, width=corner * 2)
    for x, y in tri:
        draw.ellipse([x - corner, y - corner, x + corner, y + corner], fill=mark_color)
    # 四芒星（长轴对准上下左右，斜向短轴）。
    scx, scy = pt(*SPARK_CENTER)
    points = []
    for i in range(16):
        angle = math.pi * i / 8.0
        radius = rpx(SPARK_RADIUS if i % 2 == 0 else SPARK_CORE)
        points.append((scx + radius * math.cos(angle), scy + radius * math.sin(angle)))
    draw.polygon(points, fill=spark_color)


def _mark_layer(canvas: int, scale: float, mark_color, spark_color) -> Image.Image:
    layer = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    _draw_mark(layer, scale, mark_color, spark_color)
    return layer


def full_icon(size: int, *, scale: float = LEGACY_SCALE) -> Image.Image:
    """完整应用图标：渐变圆角底 + 白色路由箭头 + 琥珀星芒。"""
    canvas = size * SS
    img = _draw_tile(canvas)
    img.alpha_composite(_mark_layer(canvas, scale, MARK_COLOR, SPARK_COLOR))
    return img.resize((size, size), Image.LANCZOS)


def round_icon(size: int, *, scale: float = LEGACY_SCALE) -> Image.Image:
    """圆形旧版图标（API 24/25 的 roundIcon）。"""
    canvas = size * SS
    img = _draw_tile(canvas)
    img.alpha_composite(_mark_layer(canvas, scale, MARK_COLOR, SPARK_COLOR))
    mask = Image.new("L", (canvas, canvas), 0)
    ImageDraw.Draw(mask).ellipse([0, 0, canvas - 1, canvas - 1], fill=255)
    img.putalpha(ImageChops.multiply(img.split()[3], mask))
    return img.resize((size, size), Image.LANCZOS)


def foreground(size: int, *, scale: float = ADAPTIVE_SCALE) -> Image.Image:
    """Android 自适应图标前景层（透明底，图形位于中央安全区）。"""
    layer = _mark_layer(size * SS, scale, MARK_COLOR, SPARK_COLOR)
    return layer.resize((size, size), Image.LANCZOS)


def monochrome(size: int, *, scale: float = STAT_SCALE) -> Image.Image:
    """纯白剪影（通知栏小图标 / 系统主题图标）。"""
    white = (255, 255, 255, 255)
    layer = _mark_layer(size * SS, scale, white, white)
    return layer.resize((size, size), Image.LANCZOS)


def svg_icon() -> str:
    """与位图同构的矢量图标（用于 Web 面板 favicon）。"""
    tx = lambda x: 128.0 + (x - BBOX_CENTER[0])  # noqa: E731
    ty = lambda y: 128.0 + (y - BBOX_CENTER[1])  # noqa: E731

    def pt(x: float, y: float) -> str:
        return f"{tx(x):.1f} {ty(y):.1f}"

    branches = " ".join(
        f"M{pt(NODE_X, y)} L{pt(*MERGE)}" for y in NODE_YS
    )
    circles = [f'<circle cx="{tx(NODE_X):.1f}" cy="{ty(y):.1f}" r="{NODE_R}"/>' for y in NODE_YS]
    circles.append(f'<circle cx="{tx(MERGE[0]):.1f}" cy="{ty(MERGE[1]):.1f}" r="{MERGE_R}"/>')
    tri = [
        pt(ARROW_BASE, 128.0 - ARROW_HALF_H),
        pt(ARROW_TIP, 128.0),
        pt(ARROW_BASE, 128.0 + ARROW_HALF_H),
    ]
    spark_points = []
    for i in range(16):
        angle = math.pi * i / 8.0
        radius = SPARK_RADIUS if i % 2 == 0 else SPARK_CORE
        spark_points.append(
            f"{tx(SPARK_CENTER[0]) + radius * math.cos(angle):.1f},"
            f"{ty(SPARK_CENTER[1]) + radius * math.sin(angle):.1f}"
        )
    stop_xml = "".join(
        f'<stop offset="{t:g}" stop-color="#{r:02X}{g:02X}{b:02X}"/>'
        for t, (r, g, b) in TILE_STOPS
    )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">'
        f'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">{stop_xml}</linearGradient></defs>'
        f'<rect x="{MARGIN:g}" y="{MARGIN:g}" width="{DESIGN - 2 * MARGIN:g}" '
        f'height="{DESIGN - 2 * MARGIN:g}" rx="{RADIUS:g}" fill="url(#g)"/>'
        f'<path d="{branches}" fill="none" stroke="#fff" stroke-width="{BRANCH_W:g}" stroke-linecap="round"/>'
        f'<path d="M{pt(*MERGE)} L{pt(ARROW_BASE + 4, 128.0)}" fill="none" stroke="#fff" '
        f'stroke-width="{SHAFT_W:g}" stroke-linecap="round"/>'
        f'<g fill="#fff">{"".join(circles)}</g>'
        f'<polygon points="{" ".join(tri)}" fill="#fff" stroke="#fff" '
        f'stroke-width="{ARROW_CORNER * 2:g}" stroke-linejoin="round"/>'
        f'<polygon points="{" ".join(spark_points)}" fill="#FFB020"/>'
        "</svg>"
    )
