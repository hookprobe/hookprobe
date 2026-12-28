# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Colour maths for the brand gate. Standard library only.

  * sRGB <-> linear, WCAG 2.x relative luminance and contrast ratio
  * OKLab / OKLCH (Bjorn Ottosson, 2020) for perceptual distance; dE here is OKLab distance x 100
  * colour-vision-deficiency simulation, Machado, Oliveira and Fernandes (2009), severity 1.0
  * the contrast grade used by color.palette in tokens.json
  * HSL, Lab and television values for the printed tables

Everything is a pure function of its arguments, so the gate is deterministic.
"""
import math

# ---------------------------------------------------------------- sRGB


def hex2rgb(h: str) -> tuple:
    h = h.strip().lstrip("#")
    if len(h) in (3, 4):
        h = "".join(c * 2 for c in h)
    if len(h) not in (6, 8):
        raise ValueError(f"not a hex colour: {h!r}")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def rgb2hex(rgb) -> str:
    return "#%02X%02X%02X" % tuple(int(c) for c in rgb)


def srgb_to_linear(c: float) -> float:
    c /= 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def linear_to_srgb(c: float) -> float:
    c = min(1.0, max(0.0, c))
    return 255.0 * (12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055)


def luminance(h: str) -> float:
    """WCAG 2.x relative luminance, 0 (black) to 1 (white)."""
    r, g, b = (srgb_to_linear(c) for c in hex2rgb(h))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    """WCAG 2.x contrast ratio, 1 to 21."""
    la, lb = luminance(a), luminance(b)
    hi, lo = (la, lb) if la >= lb else (lb, la)
    return (hi + 0.05) / (lo + 0.05)


def composite(fg: str, alpha: float, bg: str) -> str:
    """The opaque colour a translucent fg makes over bg (source-over, in sRGB as browsers do)."""
    f, b = hex2rgb(fg), hex2rgb(bg)
    return rgb2hex(tuple(round(alpha * f[i] + (1 - alpha) * b[i]) for i in range(3)))


# ---------------------------------------------------------------- contrast grade

_R = (0.05 / 1.05) ** 0.1


def grade_luminance(grade: float) -> float:
    """Luminance of a contrast grade: 0 is white, 100 is black, geometric in between."""
    return 1.05 * _R ** (grade / 10) - 0.05


def grade(h: str) -> float:
    """The contrast grade of a colour. Two colours N grades apart contrast at least 21 ** (N / 100)."""
    return 10 * math.log((luminance(h) + 0.05) / 1.05) / math.log(_R)


# ---------------------------------------------------------------- OKLab


def _linear_to_oklab(r: float, g: float, b: float) -> tuple:
    l = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_, m_, s_ = (math.copysign(abs(x) ** (1 / 3), x) for x in (l, m, s))
    return (0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
            1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
            0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_)


def _oklab_to_linear(L: float, a: float, b: float) -> tuple:
    l_ = L + 0.3963377774 * a + 0.2158037573 * b
    m_ = L - 0.1055613458 * a - 0.0638541728 * b
    s_ = L - 0.0894841775 * a - 1.2914855480 * b
    l, m, s = l_ ** 3, m_ ** 3, s_ ** 3
    return (4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
            -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
            -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s)


def oklab(h: str) -> tuple:
    return _linear_to_oklab(*(srgb_to_linear(c) for c in hex2rgb(h)))


def oklch(h: str) -> tuple:
    """(lightness 0..1, chroma, hue in degrees)."""
    L, a, b = oklab(h)
    return L, math.hypot(a, b), math.degrees(math.atan2(b, a)) % 360


def _in_gamut(lin, eps=1e-6) -> bool:
    return all(-eps <= c <= 1 + eps for c in lin)


def max_chroma(L: float, H: float) -> float:
    """Largest chroma that stays inside sRGB at this lightness and hue."""
    lo, hi = 0.0, 0.5
    cos, sin = math.cos(math.radians(H)), math.sin(math.radians(H))
    for _ in range(40):
        mid = (lo + hi) / 2
        if _in_gamut(_oklab_to_linear(L, mid * cos, mid * sin)):
            lo = mid
        else:
            hi = mid
    return lo


def oklch_to_hex(L: float, C: float, H: float) -> str:
    """OKLCH to sRGB hex. Out-of-gamut colours lose chroma, never lightness or hue."""
    C = min(C, max_chroma(L, H))
    lin = _oklab_to_linear(L, C * math.cos(math.radians(H)), C * math.sin(math.radians(H)))
    return rgb2hex(tuple(int(round(linear_to_srgb(c))) for c in lin))


# ---------------------------------------------------------------- colour-vision deficiency

CVD_KINDS = ("protan", "deutan", "tritan")
_MACHADO = {
    "protan": ((0.152286, 1.052583, -0.204868), (0.114503, 0.786281, 0.099216), (-0.003882, -0.048116, 1.051998)),
    "deutan": ((0.367322, 0.860646, -0.227968), (0.280085, 0.672501, 0.047413), (-0.011820, 0.042940, 0.968881)),
    "tritan": ((1.255528, -0.076749, -0.178779), (-0.078411, 0.930809, 0.147602), (0.004733, 0.691367, 0.303900)),
}


def _cvd_oklab(h: str, kind: str) -> tuple:
    r, g, b = (srgb_to_linear(c) for c in hex2rgb(h))
    m = _MACHADO[kind]
    return _linear_to_oklab(*(min(1.0, max(0.0, m[i][0] * r + m[i][1] * g + m[i][2] * b)) for i in range(3)))


def delta_e(a: str, b: str, kind: str = None) -> float:
    """Perceptual distance (OKLab x 100); with kind, as seen with that colour-vision deficiency."""
    if kind:
        return 100 * math.dist(_cvd_oklab(a, kind), _cvd_oklab(b, kind))
    return 100 * math.dist(oklab(a), oklab(b))


def separation(a: str, b: str) -> tuple:
    """(distance for normal vision, smallest distance across protan, deutan and tritan)."""
    return delta_e(a, b), min(delta_e(a, b, k) for k in CVD_KINDS)


# ---------------------------------------------------------------- print and CSS helpers


def hsl(h: str) -> tuple:
    r, g, b = (c / 255 for c in hex2rgb(h))
    mx, mn = max(r, g, b), min(r, g, b)
    l = (mx + mn) / 2
    if mx == mn:
        return 0, 0, round(l * 100)
    d = mx - mn
    s = d / (2 - mx - mn) if l > 0.5 else d / (mx + mn)
    if mx == r:
        hh = (g - b) / d + (6 if g < b else 0)
    elif mx == g:
        hh = (b - r) / d + 2
    else:
        hh = (r - g) / d + 4
    return round(hh * 60) % 360, round(s * 100), round(l * 100)


def lab_d50(h: str) -> tuple:
    """CIE L*a*b* under D50, the light a printer measures in. sRGB primaries, adapted with Bradford."""
    r, g, b = (srgb_to_linear(c) for c in hex2rgb(h))
    xyz = (0.4360747 * r + 0.3850649 * g + 0.1430804 * b, 0.2225045 * r + 0.7168786 * g + 0.0606169 * b, 0.0139322 * r + 0.0971045 * g + 0.7141733 * b)
    x, y, z = (v ** (1 / 3) if v > 216 / 24389 else (24389 / 27 * v + 16) / 116 for v in (xyz[0] / 0.96422, xyz[1], xyz[2] / 0.82521))
    return 116 * y - 16, 500 * (x - y), 200 * (y - z)


def bt709(h: str, bits: int) -> tuple:
    """Y Cb Cr of ITU-R BT.709 in the narrow range of television. The screen values are taken as they are, as video tools do."""
    r, g, b = (c / 255 for c in hex2rgb(h))
    y, k = 0.2126 * r + 0.7152 * g + 0.0722 * b, 2 ** (bits - 8)
    return tuple(math.floor(v * k + 0.5) for v in (16 + 219 * y, 128 + 224 * (b - y) / 1.8556, 128 + 224 * (r - y) / 1.5748))
