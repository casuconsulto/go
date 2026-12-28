#!/usr/bin/env python3
"""unique 1200x630 og card for go: green terminal type, a long url
collapsing into a short one. lowercase."""
from PIL import Image, ImageDraw, ImageFont

W, H = 1200, 630
img = Image.new("RGB", (W, H), (10, 15, 20))
d = ImageDraw.Draw(img)

def font(size):
    for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
                 "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"):
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default()

# scanlines
for y in range(0, H, 4):
    d.line([0, y, W, y], fill=(13, 20, 27))

d.text((80, 90), "go", font=font(220), fill=(74, 222, 128))
d.text((84, 350), "go.casuconsulto.click", font=font(52), fill=(215, 224, 232))
d.text((84, 430), "long url in. short link out.", font=font(40), fill=(130, 145, 160))

# the collapse: dotted long line into a solid short one
for x in range(84, 900, 26):
    d.ellipse([x, 540, x + 8, 548], fill=(70, 90, 105))
d.polygon([(920, 528), (980, 544), (920, 560)], fill=(74, 222, 128))
d.rectangle([1000, 536, 1116, 552], fill=(74, 222, 128))

img.save("public/og.png")
print("public/og.png", img.size)
