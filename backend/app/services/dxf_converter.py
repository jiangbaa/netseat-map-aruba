"""輕量級純 Python CAD (.dxf) 轉 SVG 轉換器。

支援將 AutoCAD / LibreCAD 匯出的 ASCII DXF 平面圖（LINE、LWPOLYLINE、CIRCLE、TEXT）
直接轉換為瀏覽器可無損縮放的 SVG 底圖，無需安裝額外外部轉檔工具。
"""

from __future__ import annotations

import html
import math
from typing import Any


def dxf_to_svg(dxf_text: str, width: int = 1200, height: int = 720) -> str:
    """解析 ASCII DXF 基礎幾何圖元並產出標準化 SVG 字串。"""
    raw_lines = [ln.strip() for ln in dxf_text.splitlines()]
    pairs: list[tuple[str, str]] = []
    i = 0
    while i + 1 < len(raw_lines):
        pairs.append((raw_lines[i], raw_lines[i + 1]))
        i += 2

    entities: list[dict[str, Any]] = []
    in_entities = False
    cur: dict[str, Any] | None = None

    for code, val in pairs:
        if code == "2" and val == "ENTITIES":
            in_entities = True
            continue
        if in_entities and code == "0" and val == "ENDSEC":
            if cur:
                entities.append(cur)
            break
        if not in_entities:
            continue
        if code == "0":
            if cur:
                entities.append(cur)
            cur = {"type": val.upper(), "pairs": []}
        elif cur is not None:
            cur["pairs"].append((code, val))

    lines_geom: list[tuple[float, float, float, float]] = []
    polylines: list[tuple[list[tuple[float, float]], bool]] = []
    circles: list[tuple[float, float, float]] = []
    texts: list[tuple[float, float, str]] = []

    xs: list[float] = []
    ys: list[float] = []

    def _track(x: float, y: float) -> None:
        xs.append(x)
        ys.append(y)

    for ent in entities:
        etype = ent["type"]
        ps = ent["pairs"]
        if etype == "LINE":
            d = {c: v for c, v in ps}
            try:
                x1, y1 = float(d["10"]), float(d["20"])
                x2, y2 = float(d["11"]), float(d["21"])
                lines_geom.append((x1, y1, x2, y2))
                _track(x1, y1)
                _track(x2, y2)
            except (KeyError, ValueError):
                pass
        elif etype == "LWPOLYLINE":
            pts: list[tuple[float, float]] = []
            closed = False
            px: float | None = None
            for c, v in ps:
                if c == "70" and v.isdigit() and (int(v) & 1):
                    closed = True
                elif c == "10":
                    try:
                        px = float(v)
                    except ValueError:
                        px = None
                elif c == "20" and px is not None:
                    try:
                        py = float(v)
                        pts.append((px, py))
                        _track(px, py)
                    except ValueError:
                        pass
                    px = None
            if len(pts) >= 2:
                polylines.append((pts, closed))
        elif etype == "CIRCLE":
            d = {c: v for c, v in ps}
            try:
                cx, cy, r = float(d["10"]), float(d["20"]), abs(float(d["40"]))
                circles.append((cx, cy, r))
                _track(cx - r, cy - r)
                _track(cx + r, cy + r)
            except (KeyError, ValueError):
                pass
        elif etype in ("TEXT", "MTEXT"):
            d = {c: v for c, v in ps}
            try:
                tx, ty = float(d["10"]), float(d["20"])
                txt = d.get("1", "").strip()
                if txt:
                    texts.append((tx, ty, txt))
                    _track(tx, ty)
            except (KeyError, ValueError):
                pass

    if not xs or not ys:
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}">'
            f'<rect x="20" y="20" width="{width-40}" height="{height-40}" rx="12" fill="#ffffff" stroke="#94a3b8" stroke-width="2"/>'
            f'<text x="{width//2}" y="{height//2}" text-anchor="middle" fill="#64748b" font-size="18">'
            f'CAD DXF 已載入（未偵測到標準 2D LINE/LWPOLYLINE 圖元）</text></svg>'
        )

    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    span_x = max(1e-3, max_x - min_x)
    span_y = max(1e-3, max_y - min_y)
    pad = 36.0
    scale = min((width - pad * 2) / span_x, (height - pad * 2) / span_y)
    off_x = (width - span_x * scale) / 2.0
    off_y = (height - span_y * scale) / 2.0

    def tx_pt(x: float, y: float) -> tuple[float, float]:
        sx = off_x + (x - min_x) * scale
        # DXF Y 軸朝上，SVG Y 軸朝下
        sy = height - (off_y + (y - min_y) * scale)
        return round(sx, 2), round(sy, 2)

    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="#ffffff"/>',
        '<g stroke="#334155" stroke-width="1.6" fill="none" stroke-linecap="round" stroke-linejoin="round">',
    ]
    for x1, y1, x2, y2 in lines_geom:
        sx1, sy1 = tx_pt(x1, y1)
        sx2, sy2 = tx_pt(x2, y2)
        svg_parts.append(f'<line x1="{sx1}" y1="{sy1}" x2="{sx2}" y2="{sy2}"/>')

    for pts, closed in polylines:
        coord_str = " ".join(f"{tx_pt(x, y)[0]},{tx_pt(x, y)[1]}" for x, y in pts)
        tag = "polygon" if closed else "polyline"
        svg_parts.append(f'<{tag} points="{coord_str}"/>')

    for cx, cy, r in circles:
        scx, scy = tx_pt(cx, cy)
        sr = round(max(1.0, r * scale), 2)
        svg_parts.append(f'<circle cx="{scx}" cy="{scy}" r="{sr}"/>')

    svg_parts.append("</g>")
    if texts:
        svg_parts.append('<g fill="#475569" font-family="sans-serif" font-size="13">')
        for tx, ty, txt in texts:
            stx, sty = tx_pt(tx, ty)
            svg_parts.append(f'<text x="{stx}" y="{sty}">{html.escape(txt)}</text>')
        svg_parts.append("</g>")

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)
