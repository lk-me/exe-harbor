#!/usr/bin/env python3
"""
Generate open-source geometric Windows 10/11 UI icon TrueType fonts for ExeHarbor:
  - third_party/fonts/exeharbor-segoe-mdl2.ttf   (Family: "Segoe MDL2 Assets")
  - third_party/fonts/exeharbor-segoe-fluent.ttf (Family: "Segoe Fluent Icons")

Provides crisp vector outlines for Private Use Area codepoints used by modern
Windows applications (Firefox, Chrome/Edge, Electron, WinUI/UWP) such as window
caption controls (U+E921 Minimize, U+E922 Maximize, U+E923 Restore, U+E8BB Close)
and common toolbar chevrons/actions.

Zero external dependencies (Python 3 standard library only). Reproducible output.
MIT License - Original geometric outlines authored for ExeHarbor.
"""

from __future__ import annotations

import math
import os
import struct
import sys
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

UPEM = 2048
Point = Tuple[int, int]
Contour = List[Point]


def signed_area2(pts: Sequence[Point]) -> int:
    area = 0
    n = len(pts)
    for i in range(n):
        x1, y1 = pts[i]
        x2, y2 = pts[(i + 1) % n]
        area += x1 * y2 - x2 * y1
    return area


def ensure_winding(pts: Sequence[Point], clockwise: bool) -> Contour:
    """In TrueType (Y-up), clockwise contours have negative signed area (solid),
    counter-clockwise contours have positive signed area (hole)."""
    out = [(int(round(x)), int(round(y))) for x, y in pts]
    area = signed_area2(out)
    if clockwise and area > 0:
        out.reverse()
    elif not clockwise and area < 0:
        out.reverse()
    return out


def rect(x0: int, y0: int, x1: int, y1: int, clockwise: bool = True) -> Contour:
    return ensure_winding([(x0, y0), (x0, y1), (x1, y1), (x1, y0)], clockwise)


def hollow_rect(x0: int, y0: int, x1: int, y1: int, thickness: int) -> List[Contour]:
    return [
        rect(x0, y0, x1, y1, clockwise=True),
        rect(x0 + thickness, y0 + thickness, x1 - thickness, y1 - thickness, clockwise=False),
    ]


def stroke_segment(x0: float, y0: float, x1: float, y1: float, width: float) -> Contour:
    dx = x1 - x0
    dy = y1 - y0
    length = math.hypot(dx, dy)
    if length < 1e-6:
        r = width / 2.0
        return rect(int(x0 - r), int(y0 - r), int(x0 + r), int(y0 + r), clockwise=True)
    nx = -dy / length * (width / 2.0)
    ny = dx / length * (width / 2.0)
    return ensure_winding(
        [
            (x0 + nx, y0 + ny),
            (x1 + nx, y1 + ny),
            (x1 - nx, y1 - ny),
            (x0 - nx, y0 - ny),
        ],
        clockwise=True,
    )


def glyph_notdef() -> List[Contour]:
    return hollow_rect(256, 128, 1792, 1920, 128)


def glyph_minimize() -> List[Contour]:
    # Clean horizontal line centered vertically (matches Windows 10/11 caption bar)
    return [rect(128, 944, 1920, 1104, clockwise=True)]


def glyph_maximize() -> List[Contour]:
    # Crisp 1-stroke hollow square
    return hollow_rect(128, 128, 1920, 1920, 160)


def glyph_restore() -> List[Contour]:
    # Classic two overlapping hollow squares: front [128..1536], back peek [512..1920]
    front = hollow_rect(128, 128, 1536, 1536, 154)
    t = 154
    back_l = ensure_winding(
        [
            (512, 1536),
            (512, 1920),
            (1920, 1920),
            (1920, 512),
            (1536, 512),
            (1536, 512 + t),
            (1920 - t, 512 + t),
            (1920 - t, 1920 - t),
            (512 + t, 1920 - t),
            (512 + t, 1536),
        ],
        clockwise=True,
    )
    return front + [back_l]


def glyph_close() -> List[Contour]:
    # Exact 12-vertex non-self-intersecting 45-degree X spanning [128, 1920]
    a, b, c, w = 128, 1920, 1024, 113
    pts = [
        (a, b - w),
        (a + w, b),
        (c, c + w),
        (b - w, b),
        (b, b - w),
        (c + w, c),
        (b, a + w),
        (b - w, a),
        (c, c - w),
        (a + w, a),
        (a, a + w),
        (c - w, c),
    ]
    return [ensure_winding(pts, clockwise=True)]


def glyph_plus() -> List[Contour]:
    a, b, c, h = 160, 1888, 1024, 80
    pts = [
        (c - h, b),
        (c + h, b),
        (c + h, c + h),
        (b, c + h),
        (b, c - h),
        (c + h, c - h),
        (c + h, a),
        (c - h, a),
        (c - h, c - h),
        (a, c - h),
        (a, c + h),
        (c - h, c + h),
    ]
    return [ensure_winding(pts, clockwise=True)]


def glyph_hamburger() -> List[Contour]:
    return [
        rect(160, 1480, 1888, 1640, clockwise=True),
        rect(160, 944, 1888, 1104, clockwise=True),
        rect(160, 408, 1888, 568, clockwise=True),
    ]


def glyph_more() -> List[Contour]:
    r = 120
    cy = 1024
    return [
        rect(384 - r, cy - r, 384 + r, cy + r, clockwise=True),
        rect(1024 - r, cy - r, 1024 + r, cy + r, clockwise=True),
        rect(1664 - r, cy - r, 1664 + r, cy + r, clockwise=True),
    ]


def glyph_chevron_down() -> List[Contour]:
    w = 113
    pts = [
        (192, 1344 + w),
        (192 + w, 1456),
        (1024, 624 + w),
        (1856 - w, 1456),
        (1856, 1344 + w),
        (1024, 624 - w),
    ]
    return [ensure_winding(pts, clockwise=True)]


def glyph_chevron_up() -> List[Contour]:
    w = 113
    pts = [
        (192, 704 - w),
        (1024, 1424 + w),
        (1856, 704 - w),
        (1856 - w, 592),
        (1024, 1424 - w),
        (192 + w, 592),
    ]
    return [ensure_winding(pts, clockwise=True)]


def glyph_chevron_left() -> List[Contour]:
    w = 113
    pts = [
        (1344 + w, 1856),
        (1456, 1856 - w),
        (624 + w, 1024),
        (1456, 192 + w),
        (1344 + w, 192),
        (624 - w, 1024),
    ]
    return [ensure_winding(pts, clockwise=True)]


def glyph_chevron_right() -> List[Contour]:
    w = 113
    pts = [
        (704 - w, 1856),
        (1424 + w, 1024),
        (704 - w, 192),
        (592, 192 + w),
        (1424 - w, 1024),
        (592, 1856 - w),
    ]
    return [ensure_winding(pts, clockwise=True)]


def glyph_checkmark() -> List[Contour]:
    w = 110
    pts = [
        (192, 920),
        (304, 1032),
        (768, 568),
        (1744, 1544),
        (1856, 1432),
        (768, 344),
    ]
    return [ensure_winding(pts, clockwise=True)]


def glyph_arrow_left() -> List[Contour]:
    shaft = rect(360, 944, 1888, 1104, clockwise=True)
    head = ensure_winding(
        [
            (940, 1740),
            (1054, 1626),
            (452, 1024),
            (1054, 422),
            (940, 308),
            (224, 1024),
        ],
        clockwise=True,
    )
    return [shaft, head]


def glyph_arrow_right() -> List[Contour]:
    shaft = rect(160, 944, 1688, 1104, clockwise=True)
    head = ensure_winding(
        [
            (1108, 1740),
            (1824, 1024),
            (1108, 308),
            (994, 422),
            (1596, 1024),
            (994, 1626),
        ],
        clockwise=True,
    )
    return [shaft, head]


def glyph_fullscreen() -> List[Contour]:
    # Top-right & bottom-left corner brackets
    tr = ensure_winding(
        [
            (1200, 1920),
            (1920, 1920),
            (1920, 1200),
            (1760, 1200),
            (1760, 1760),
            (1200, 1760),
        ],
        clockwise=True,
    )
    bl = ensure_winding(
        [
            (128, 848),
            (288, 848),
            (288, 288),
            (848, 288),
            (848, 128),
            (128, 128),
        ],
        clockwise=True,
    )
    diag = stroke_segment(260, 260, 1788, 1788, 150)
    return [tr, bl, diag]


def glyph_back_to_window() -> List[Contour]:
    tr = ensure_winding(
        [
            (1120, 1840),
            (1280, 1840),
            (1280, 1280),
            (1840, 1280),
            (1840, 1120),
            (1120, 1120),
        ],
        clockwise=True,
    )
    bl = ensure_winding(
        [
            (208, 928),
            (928, 928),
            (928, 208),
            (768, 208),
            (768, 768),
            (208, 768),
        ],
        clockwise=True,
    )
    return [tr, bl]


def glyph_search() -> List[Contour]:
    # Regular 12-gon ring centered at (860, 1188), outer r=620, inner r=470 + handle
    cx, cy, ro, ri = 860, 1188, 620, 470
    outer = [
        (cx + ro * math.cos(2 * math.pi * i / 16), cy + ro * math.sin(2 * math.pi * i / 16))
        for i in range(16)
    ]
    inner = [
        (cx + ri * math.cos(2 * math.pi * i / 16), cy + ri * math.sin(2 * math.pi * i / 16))
        for i in range(16)
    ]
    handle = stroke_segment(1270, 778, 1860, 188, 160)
    return [ensure_winding(outer, True), ensure_winding(inner, False), handle]


def glyph_refresh() -> List[Contour]:
    # Open circular arc + arrow head
    cx, cy, ro, ri = 1024, 1024, 720, 560
    steps = 18
    start_deg = 35.0
    end_deg = 320.0
    outer_pts = []
    inner_pts = []
    for i in range(steps + 1):
        ang = math.radians(start_deg + (end_deg - start_deg) * i / steps)
        outer_pts.append((cx + ro * math.cos(ang), cy + ro * math.sin(ang)))
        inner_pts.append((cx + ri * math.cos(ang), cy + ri * math.sin(ang)))
    arc = ensure_winding(outer_pts + list(reversed(inner_pts)), clockwise=True)
    # Arrow head pointing at top-right end of arc
    ax = cx + 640 * math.cos(math.radians(start_deg))
    ay = cy + 640 * math.sin(math.radians(start_deg))
    arrow = ensure_winding(
        [(ax + 120, ay + 280), (ax + 160, ay - 120), (ax - 240, ay - 60)],
        clockwise=True,
    )
    return [arc, arrow]


def glyph_download() -> List[Contour]:
    shaft = rect(944, 620, 1104, 1880, clockwise=True)
    head = ensure_winding(
        [
            (460, 1040),
            (574, 1154),
            (1024, 704),
            (1474, 1154),
            (1588, 1040),
            (1024, 476),
        ],
        clockwise=True,
    )
    tray = rect(224, 192, 1824, 352, clockwise=True)
    return [shaft, head, tray]


def glyph_home() -> List[Contour]:
    roof = ensure_winding(
        [
            (160, 1024),
            (1024, 1888),
            (1888, 1024),
            (1774, 910),
            (1024, 1660),
            (274, 910),
        ],
        clockwise=True,
    )
    body = ensure_winding(
        [
            (384, 1120),
            (544, 1120),
            (544, 352),
            (1504, 352),
            (1504, 1120),
            (1664, 1120),
            (1664, 192),
            (384, 192),
        ],
        clockwise=True,
    )
    return [roof, body]


def glyph_settings() -> List[Contour]:
    # Clean gear ring (16-gon outer/inner)
    cx, cy = 1024, 1024
    outer = []
    for i in range(16):
        r = 820 if (i % 2 == 0) else 640
        ang = 2 * math.pi * i / 16.0
        outer.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    inner = [
        (cx + 320 * math.cos(2 * math.pi * i / 16.0), cy + 320 * math.sin(2 * math.pi * i / 16.0))
        for i in range(16)
    ]
    return [ensure_winding(outer, True), ensure_winding(inner, False)]


def glyph_delete() -> List[Contour]:
    lid = rect(256, 1536, 1792, 1696, clockwise=True)
    handle = rect(768, 1696, 1280, 1856, clockwise=True)
    bin_box = hollow_rect(416, 192, 1632, 1440, 154)
    return [lid, handle] + bin_box


def build_glyph_catalog() -> Dict[int, List[Contour]]:
    """Map Unicode codepoints to geometric vector outlines."""
    minimize = glyph_minimize()
    maximize = glyph_maximize()
    restore = glyph_restore()
    close = glyph_close()
    return {
        # Space (empty outline)
        0x0020: [],
        # Core Windows 10/11 caption controls (Firefox, Chrome, Edge, Electron, WinUI)
        0xE8BB: close,      # ChromeClose
        0xE921: minimize,   # ChromeMinimize
        0xE922: maximize,   # ChromeMaximize
        0xE923: restore,    # ChromeRestore
        0xE949: minimize,   # ChromeMinimizeContrast
        0xE94A: maximize,   # ChromeMaximizeContrast
        0xE94B: restore,    # ChromeRestoreContrast
        0xEF2C: close,      # ChromeCloseContrast
        0xEF2D: minimize,   # ChromeMinimizeContrast (Fluent alias)
        0xEF2E: maximize,   # ChromeMaximizeContrast (Fluent alias)
        0xEF2F: restore,    # ChromeRestoreContrast (Fluent alias)
        # Common UI action & navigation icons
        0xE700: glyph_hamburger(),
        0xE70D: glyph_chevron_down(),
        0xE70E: glyph_chevron_up(),
        0xE710: glyph_plus(),
        0xE711: close,      # Cancel
        0xE712: glyph_more(),
        0xE713: glyph_settings(),
        0xE721: glyph_search(),
        0xE72A: glyph_arrow_right(),
        0xE72B: glyph_arrow_left(),
        0xE72C: glyph_refresh(),
        0xE738: minimize,   # Remove / Minus
        0xE73E: glyph_checkmark(),
        0xE73F: glyph_back_to_window(),
        0xE740: glyph_fullscreen(),
        0xE74D: glyph_delete(),
        0xE76B: glyph_chevron_left(),
        0xE76C: glyph_chevron_right(),
        0xE76E: glyph_chevron_up(),
        0xE76F: glyph_chevron_down(),
        0xE80F: glyph_home(),
        0xE896: glyph_download(),
        0xE971: glyph_chevron_up(),
        0xE972: glyph_chevron_down(),
        0xE973: glyph_chevron_left(),
        0xE974: glyph_chevron_right(),
    }


def encode_simple_glyph(contours: List[Contour]) -> Tuple[bytes, Tuple[int, int, int, int], int]:
    """Encode a simple TrueType glyph record padded to a 4-byte boundary.
    Returns (raw_bytes, (xMin, yMin, xMax, yMax), num_points)."""
    if not contours:
        return b"", (0, 0, 0, 0), 0
    all_pts: List[Point] = []
    end_pts: List[int] = []
    for c in contours:
        all_pts.extend(c)
        end_pts.append(len(all_pts) - 1)
    xs = [p[0] for p in all_pts]
    ys = [p[1] for p in all_pts]
    x_min, y_min, x_max, y_max = min(xs), min(ys), max(xs), max(ys)

    out = bytearray()
    out += struct.pack(">hhhhh", len(contours), x_min, y_min, x_max, y_max)
    for ep in end_pts:
        out += struct.pack(">H", ep)
    out += struct.pack(">H", 0)  # instructionLength = 0

    # Flags: 0x01 (on-curve, 16-bit signed dx & dy)
    out += bytes([0x01] * len(all_pts))

    prev_x = 0
    for x, _ in all_pts:
        out += struct.pack(">h", x - prev_x)
        prev_x = x
    prev_y = 0
    for _, y in all_pts:
        out += struct.pack(">h", y - prev_y)
        prev_y = y

    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out), (x_min, y_min, x_max, y_max), len(all_pts)


def build_cmap_format4(cp_to_gid: Dict[int, int]) -> bytes:
    """Build cmap table with Format 4 subtable for Unicode BMP (platform 0/3 & 3/1)."""
    sorted_cps = sorted(cp_to_gid.keys())
    segments: List[Tuple[int, int, int]] = []  # (start, end, idDelta)
    for cp in sorted_cps:
        gid = cp_to_gid[cp]
        delta = (gid - cp) & 0xFFFF
        if segments and segments[-1][1] + 1 == cp and segments[-1][2] == delta:
            s0, _, d0 = segments[-1]
            segments[-1] = (s0, cp, d0)
        else:
            segments.append((cp, cp, delta))
    segments.append((0xFFFF, 0xFFFF, 1))

    seg_count = len(segments)
    seg_count_x2 = seg_count * 2
    entry_selector = int(math.floor(math.log2(seg_count)))
    search_range = (1 << entry_selector) * 2
    range_shift = seg_count_x2 - search_range

    sub = bytearray()
    sub += struct.pack(
        ">HHHHHHH",
        4,              # format
        0,              # length placeholder
        0,              # language
        seg_count_x2,
        search_range,
        entry_selector,
        range_shift,
    )
    for _, end, _ in segments:
        sub += struct.pack(">H", end)
    sub += struct.pack(">H", 0)  # reservedPad
    for start, _, _ in segments:
        sub += struct.pack(">H", start)
    for _, _, delta in segments:
        sub += struct.pack(">H", delta)
    for _ in segments:
        sub += struct.pack(">H", 0)  # idRangeOffset = 0

    struct.pack_into(">H", sub, 2, len(sub))

    # cmap header with 2 encoding records: (0, 3) Unicode BMP and (3, 1) Windows Unicode BMP
    header_size = 4 + 2 * 8
    header = struct.pack(">HH", 0, 2)
    header += struct.pack(">HHL", 0, 3, header_size)
    header += struct.pack(">HHL", 3, 1, header_size)
    return header + bytes(sub)


def build_name_table(family: str, ps_name: str, unique_id: str) -> bytes:
    records_spec = [
        (0, "Copyright (c) ExeHarbor Contributors. MIT License."),
        (1, family),
        (2, "Regular"),
        (3, unique_id),
        (4, family),
        (5, "Version 1.000"),
        (6, ps_name),
        (13, "MIT License - Original geometric UI icon outlines authored for ExeHarbor."),
        (16, family),
        (17, "Regular"),
    ]
    entries: List[Tuple[int, int, int, int, bytes]] = []
    # Platform 1 (Macintosh, Roman, English)
    for name_id, text in records_spec:
        entries.append((1, 0, 0, name_id, text.encode("ascii")))
    # Platform 3 (Windows, Unicode BMP, en-US)
    for name_id, text in records_spec:
        entries.append((3, 1, 0x0409, name_id, text.encode("utf-16-be")))
    entries.sort(key=lambda e: (e[0], e[1], e[2], e[3]))

    string_pool = bytearray()
    record_bytes = bytearray()
    for plat, enc, lang, nid, raw in entries:
        offset = len(string_pool)
        string_pool += raw
        record_bytes += struct.pack(">HHHHHH", plat, enc, lang, nid, len(raw), offset)

    storage_offset = 6 + len(record_bytes)
    header = struct.pack(">HHH", 0, len(entries), storage_offset)
    return header + bytes(record_bytes) + bytes(string_pool)


def sfnt_checksum(data: bytes) -> int:
    padded = data + b"\x00" * ((4 - len(data) % 4) % 4)
    total = 0
    for i in range(0, len(padded), 4):
        total = (total + struct.unpack_from(">I", padded, i)[0]) & 0xFFFFFFFF
    return total


def build_ttf(family: str, ps_name: str, unique_id: str) -> bytes:
    catalog = build_glyph_catalog()

    # Glyph 0 = .notdef, followed by sorted codepoints
    glyph_outlines: List[Tuple[int, List[Contour]]] = [(-1, glyph_notdef())]
    cp_to_gid: Dict[int, int] = {}
    for cp in sorted(catalog.keys()):
        gid = len(glyph_outlines)
        cp_to_gid[cp] = gid
        glyph_outlines.append((cp, catalog[cp]))

    num_glyphs = len(glyph_outlines)
    glyf_data = bytearray()
    loca_offsets: List[int] = []
    hmtx_data = bytearray()

    global_xmin, global_ymin = 32767, 32767
    global_xmax, global_ymax = -32768, -32768
    min_lsb = 32767
    min_rsb = 32767
    max_extent = 0
    max_points = 0
    max_contours = 0

    for cp, contours in glyph_outlines:
        loca_offsets.append(len(glyf_data))
        raw, (x0, y0, x1, y1), npts = encode_simple_glyph(contours)
        glyf_data += raw
        adv = 1024 if cp == 0x0020 else UPEM
        if contours:
            lsb = x0
            rsb = adv - x1
            extent = x1
            global_xmin = min(global_xmin, x0)
            global_ymin = min(global_ymin, y0)
            global_xmax = max(global_xmax, x1)
            global_ymax = max(global_ymax, y1)
            min_lsb = min(min_lsb, lsb)
            min_rsb = min(min_rsb, rsb)
            max_extent = max(max_extent, extent)
            max_points = max(max_points, npts)
            max_contours = max(max_contours, len(contours))
        else:
            lsb = 0
        hmtx_data += struct.pack(">Hh", adv, lsb)
    loca_offsets.append(len(glyf_data))

    loca_data = b"".join(struct.pack(">I", off) for off in loca_offsets)

    head_data = struct.pack(
        ">HHIIIHHQQhhhhHHhhh",
        1, 0,               # major, minor
        0x00010000,         # fontRevision 1.0
        0,                  # checkSumAdjustment (patched later)
        0x5F0F3CF5,         # magicNumber
        0x000B,             # flags
        UPEM,               # unitsPerEm
        0, 0,               # created, modified
        global_xmin, global_ymin, global_xmax, global_ymax,
        0,                  # macStyle
        8,                  # lowestRecPPEM
        2,                  # fontDirectionHint
        1,                  # indexToLocFormat (32-bit offsets)
        0,                  # glyphDataFormat
    )
    assert len(head_data) == 54

    hhea_data = struct.pack(
        ">HHhhhHhhhhhhhhhhhH",
        1, 0,               # major, minor
        UPEM, 0, 0,         # ascender, descender, lineGap
        UPEM,               # advanceWidthMax
        min_lsb, min_rsb, max_extent,
        1, 0, 0,            # caretSlopeRise, caretSlopeRun, caretOffset
        0, 0, 0, 0,         # reserved
        0,                  # metricDataFormat
        num_glyphs,         # numberOfHMetrics
    )
    assert len(hhea_data) == 36

    maxp_data = struct.pack(
        ">IHHHHHHHHHHHHHH",
        0x00010000,
        num_glyphs,
        max_points,
        max_contours,
        0, 0,               # composite points/contours
        2,                  # maxZones
        0, 0, 0, 0, 0, 0,   # twilight/storage/defs/stack/instructions
        0, 0,               # component elements/depth
    )
    assert len(maxp_data) == 32

    first_cp = min(cp_to_gid.keys())
    last_cp = max(cp_to_gid.keys())
    panose = bytes([2, 0, 5, 0, 0, 0, 0, 0, 0, 0])
    os2_data = struct.pack(
        ">HhHHHh10h10sIIII4sHHHhhhHHIIhhHHH",
        4,                  # version 4
        UPEM,               # xAvgCharWidth
        400,                # usWeightClass (Regular)
        5,                  # usWidthClass (Normal)
        0,                  # fsType (installable)
        1434, 1331, 0, 287, # subscript
        1434, 1331, 0, 977, # superscript
        102, 1024,          # strikeout size, pos
        0,                  # sFamilyClass
        panose,
        1,                  # ulUnicodeRange1: Basic Latin (space)
        1 << 28,            # ulUnicodeRange2: Private Use Area (bit 60)
        0, 0,               # ulUnicodeRange3, 4
        b"EXHB",            # achVendID
        0x00C0,             # fsSelection: REGULAR | USE_TYPO_METRICS
        first_cp, last_cp,  # usFirstCharIndex, usLastCharIndex
        UPEM, 0, 0,         # sTypoAscender, sTypoDescender, sTypoLineGap
        UPEM, 0,            # usWinAscent, usWinDescent
        1, 0,               # ulCodePageRange1 (Latin 1), 2
        1024, UPEM,         # sxHeight, sCapHeight
        0, 0x0020, 0,       # usDefaultChar, usBreakChar, usMaxContext
    )
    assert len(os2_data) == 96

    cmap_data = build_cmap_format4(cp_to_gid)
    name_data = build_name_table(family, ps_name, unique_id)
    post_data = struct.pack(">IihhIIIII", 0x00030000, 0, -100, 100, 1, 0, 0, 0, 0)
    assert len(post_data) == 32

    tables: Dict[bytes, bytes] = {
        b"OS/2": os2_data,
        b"cmap": cmap_data,
        b"glyf": bytes(glyf_data),
        b"head": head_data,
        b"hhea": hhea_data,
        b"hmtx": bytes(hmtx_data),
        b"loca": loca_data,
        b"maxp": maxp_data,
        b"name": name_data,
        b"post": post_data,
    }
    tags = sorted(tables.keys())
    num_tables = len(tags)
    entry_selector = int(math.floor(math.log2(num_tables)))
    search_range = (1 << entry_selector) * 16
    range_shift = num_tables * 16 - search_range

    offset = 12 + num_tables * 16
    directory = bytearray()
    body = bytearray()
    head_offset = 0
    for tag in tags:
        raw = tables[tag]
        if tag == b"head":
            head_offset = offset
        checksum = sfnt_checksum(raw)
        directory += struct.pack(">4sIII", tag, checksum, offset, len(raw))
        padded = raw + b"\x00" * ((4 - len(raw) % 4) % 4)
        body += padded
        offset += len(padded)

    sfnt = bytearray()
    sfnt += struct.pack(">IHHHH", 0x00010000, num_tables, search_range, entry_selector, range_shift)
    sfnt += directory
    sfnt += body

    total_sum = sfnt_checksum(bytes(sfnt))
    adjustment = (0xB1B0AFBA - total_sum) & 0xFFFFFFFF
    struct.pack_into(">I", sfnt, head_offset + 8, adjustment)
    return bytes(sfnt)


def main(argv: Sequence[str]) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    out_dir = Path(argv[1]) if len(argv) > 1 else repo_root / "third_party" / "fonts"
    out_dir.mkdir(parents=True, exist_ok=True)

    outputs = [
        ("exeharbor-segoe-mdl2.ttf", "Segoe MDL2 Assets", "SegoeMDL2Assets", "ExeHarbor:SegoeMDL2Assets:1.0"),
        ("exeharbor-segoe-fluent.ttf", "Segoe Fluent Icons", "SegoeFluentIcons", "ExeHarbor:SegoeFluentIcons:1.0"),
    ]
    for filename, family, ps_name, uid in outputs:
        data = build_ttf(family, ps_name, uid)
        target = out_dir / filename
        target.write_bytes(data)
        print(f"Generated {target} ({len(data)} bytes) -> Family: {family}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
