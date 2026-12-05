"""Create the test files (synthetic data only)."""
import os
import random
import sys

from PIL import Image, ImageDraw

out = sys.argv[1]
rng = random.Random(7)


def picture(seed, size=(320, 240)):
    r = random.Random(seed)
    im = Image.new("RGB", size)
    d = ImageDraw.Draw(im)
    for y in range(size[1]):
        d.line([0, y, size[0], y], fill=(y % 256, (2 * y) % 256, 160))
    for _ in range(40):
        x, y = r.randrange(size[0]), r.randrange(size[1])
        d.ellipse([x, y, x + r.randrange(10, 70), y + r.randrange(10, 70)],
                  fill=tuple(r.randrange(256) for _ in range(3)))
    return im


def write(name, data):
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)


write("keep.txt", b"This file is not deleted (test data).\n")
write("note.txt", b"CONFIDENTIAL NOTE - test data for ForensiX.\n")
picture(1).save(os.path.join(out, "report.pdf"))
picture(2).save(os.path.join(out, "photo.jpg"), quality=90)
picture(3).save(os.path.join(out, "Quarterly Plan 2026.png"))
write("big.bin", bytes(rng.randrange(256) for _ in range(300_000)))
