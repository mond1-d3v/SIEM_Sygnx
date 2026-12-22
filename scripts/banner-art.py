"""Génère server/banner-art.ts : le logo Sygnx (symbole + logotype) converti en art ASCII à densité.

Usage (mainteneurs) : python scripts/banner-art.py   — nécessite Pillow (pip install pillow).
Chaque case de texte (environ deux fois plus haute que large) reçoit un caractère selon la part de la case
couverte par le logo (« .:-=+*#%@ », du plus clair au plus dense) et une couleur : bleu pour le symbole
et le X, clair pour « SYGN ».
"""
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
RAMP = " .:-=+*#%@"

def compose(cols: int, mark_rows: int) -> tuple[Image.Image, float]:
    """Symbole centré au-dessus du logotype ; renvoie l'image et la largeur d'une case en pixels."""
    mark = Image.open(ROOT / "public/logos/sygnx-192.png").convert("RGBA")
    mark = mark.crop(mark.getbbox())           # sans la marge transparente
    word = Image.open(ROOT / "public/logos/sygnx-wordmark-dark.png").convert("RGBA")
    word = word.crop(word.getbbox())
    W = 2400                                   # largeur de travail (le logotype occupe toute la largeur)
    cw = W / cols
    word = word.resize((W, round(word.height * W / word.width)), Image.LANCZOS)
    mh = round(mark_rows * 2.05 * cw)
    mw = round(mark.width * mh / mark.height)
    mark = mark.resize((mw, mh), Image.LANCZOS)
    gap = round(1.2 * 2.05 * cw)
    img = Image.new("RGBA", (W, mh + gap + word.height), (0, 0, 0, 0))
    img.alpha_composite(mark, ((W - mw) // 2, 0))
    img.alpha_composite(word, (0, mh + gap))
    return img, cw

def render(cols: int, mark_rows: int) -> tuple[list[str], list[str]]:
    big, cw = compose(cols, mark_rows)
    ch = cw * 2.05                 # une case de terminal est environ deux fois plus haute que large
    rows = round(big.height / ch)
    px = big.load()
    text, color = [], []
    for r in range(rows):
        line, mask = "", ""
        for c in range(cols):
            x0, y0 = int(c * cw), int(r * ch)
            x1, y1 = max(x0 + 1, int((c + 1) * cw)), max(y0 + 1, int(min(big.height, (r + 1) * ch)))
            n = cov = blue = 0
            for y in range(y0, y1):
                for x in range(x0, x1):
                    R, G, B, A = px[x, y]
                    n += 1
                    if A > 0:
                        cov += A / 255
                        if B > R + 60: blue += A / 255
            k = cov / n if n else 0
            i = 0 if k < 0.06 else max(1, min(len(RAMP) - 1, int(round(k ** 0.85 * (len(RAMP) - 1)))))
            line += RAMP[i]
            mask += " " if i == 0 else ("b" if blue >= cov / 2 else "w")
        text.append(line.rstrip()); color.append(mask[: len(line.rstrip())])
    while text and not text[0].strip(): text.pop(0); color.pop(0)
    while text and not text[-1].strip(): text.pop(); color.pop()
    return text, color

out = ["// Fichier généré par scripts/banner-art.py à partir de public/logos : ne pas modifier à la main.",
       "// text : caractères de densité ; color : b = bleu Sygnx, w = clair, espace = vide.", ""]
for name, cols, mark_rows in (("WIDE", 92, 13), ("MEDIUM", 60, 9)):
    t, c = render(cols, mark_rows)
    out.append(f"export const {name} = {{")
    out.append("  text: [")
    out += [f"    {line!r}," for line in t]
    out.append("  ],\n  color: [")
    out += [f"    {m!r}," for m in c]
    out.append("  ],\n};\n")
(ROOT / "server/banner-art.ts").write_text("\n".join(out).replace("'", "'"), encoding="utf-8", newline="\n")
print("server/banner-art.ts écrit")
