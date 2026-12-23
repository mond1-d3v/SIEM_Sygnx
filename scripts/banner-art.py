"""Génère server/banner-art.ts : le logo Sygnx en art « demi-blocs » (█ ▀ ▄ sur fond ░).

Usage (mainteneurs) : python scripts/banner-art.py   — nécessite Pillow (pip install pillow).
Chaque case de texte couvre deux pixels superposés de l'image réduite : les deux allumés → █, le haut seul → ▀,
le bas seul → ▄, aucun → ░ (trame de fond). Couleurs : bleu Sygnx pour le symbole et le X, clair pour « SYGN ».
Trois mises en page : symbole à gauche du logotype (terminaux larges), symbole au-dessus du logotype (moyens, étroits).
"""
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent


def load(name: str) -> Image.Image:
    im = Image.open(ROOT / "public/logos" / name).convert("RGBA")
    return im.crop(im.getbbox())


def fit(im: Image.Image, h: int) -> Image.Image:
    """Réduit à h pixels de haut (une case = 1 px de large, 2 px de haut : l'image est déjà carrée en pixels)."""
    w = max(1, round(im.width * h / im.height))
    return im.resize((w, h), Image.LANCZOS)


def blit(canvas: list[list[str]], im: Image.Image, x0: int, y0: int, mode: str, split: int | None = None) -> None:
    """Pose l'image sur la grille de pixels : mode 'b' (bleu) ou 'w' (clair) ; avec split, les colonnes ≥ split sont bleues."""
    px = im.load()
    for y in range(im.height):
        for x in range(im.width):
            if px[x, y][3] >= 110:
                canvas[y0 + y][x0 + x] = "b" if mode == "b" or (split is not None and x >= split) else "w"


def x_start(word: Image.Image) -> int:
    """Colonne où commence le « X » du logotype : dernière colonne vide avant la dernière lettre."""
    px = word.load()
    empty = [all(px[x, y][3] < 110 for y in range(word.height)) for x in range(word.width)]
    x = word.width - 1
    while x > 0 and not empty[x]: x -= 1
    return x


def to_text(canvas: list[list[str]]) -> tuple[list[str], list[str]]:
    """Grille de pixels (hauteur paire) → lignes de demi-blocs + masque de couleur par case."""
    text, color = [], []
    for r in range(0, len(canvas), 2):
        top, bot = canvas[r], canvas[r + 1]
        line, mask = "", ""
        for t, b in zip(top, bot):
            if t and b: ch = "█"
            elif t: ch = "▀"
            elif b: ch = "▄"
            else: ch = "░"
            line += ch
            mask += (t or b or ".")
        text.append(line); color.append(mask)
    return text, color


def side(mark_h: int, word_h: int, gap: int, pad: int) -> tuple[list[str], list[str]]:
    mark, word = fit(load("sygnx-192.png"), mark_h), fit(load("sygnx-wordmark-dark.png"), word_h)
    W = pad + mark.width + gap + word.width + pad
    H = mark_h + 2 * pad
    H += H % 2
    canvas = [["" for _ in range(W)] for _ in range(H)]
    blit(canvas, mark, pad, pad, "b")
    blit(canvas, word, pad + mark.width + gap, pad + (mark_h - word_h) // 2, "w", x_start(word))
    return to_text(canvas)


def stacked(mark_h: int, word_h: int, gap: int, pad: int) -> tuple[list[str], list[str]]:
    mark, word = fit(load("sygnx-192.png"), mark_h), fit(load("sygnx-wordmark-dark.png"), word_h)
    W = max(mark.width, word.width) + 2 * pad
    H = pad + mark_h + gap + word_h + pad
    H += H % 2
    canvas = [["" for _ in range(W)] for _ in range(H)]
    blit(canvas, mark, (W - mark.width) // 2, pad, "b")
    blit(canvas, word, (W - word.width) // 2, pad + mark_h + gap, "w", x_start(word))
    return to_text(canvas)


out = ["// Fichier généré par scripts/banner-art.py à partir de public/logos : ne pas modifier à la main.",
       "// text : demi-blocs (█ ▀ ▄, fond ░) ; color : b = bleu Sygnx, w = clair, . = trame de fond.", ""]
LAYOUTS = (("WIDE", lambda: side(26, 10, 5, 2)), ("MEDIUM", lambda: stacked(28, 10, 4, 2)), ("NARROW", lambda: stacked(20, 8, 3, 2)))
for name, make in LAYOUTS:
    t, c = make()
    out.append(f"export const {name} = {{")
    out.append("  text: [")
    out += [f"    {line!r}," for line in t]
    out.append("  ],\n  color: [")
    out += [f"    {m!r}," for m in c]
    out.append("  ],\n};\n")
(ROOT / "server/banner-art.ts").write_text("\n".join(out), encoding="utf-8", newline="\n")
for n, make in LAYOUTS:
    t, _ = make(); print(n, len(t[0]), "x", len(t)); print("\n".join(t))
