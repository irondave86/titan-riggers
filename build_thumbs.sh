#!/bin/sh
# Build gallery thumbnails: thumbs/<same file name>
#
# Usage (run from the site's main folder, the one with gallery-data.js):
#   sh build_thumbs.sh                 make thumbnails for every photo in gallery-data.js
#   sh build_thumbs.sh NEW.jpeg ...    make thumbnails only for the named photo(s)
#
# Each thumbnail is sized so its SHORT side is 540 px (enough for a 3:4 tile
# at 2x on desktop), saved as a progressive JPEG at quality 72, with no EXIF.
# Photos already smaller than that are kept at their own size (never enlarged).
# Thumbnails are always made from the photo as it is stored, so make sure the
# photo is saved upright first.
#
# Needs Python 3 with Pillow (pip install pillow). If mozjpeg's "cjpeg" is
# installed it is used for slightly smaller files; otherwise Pillow writes them.

set -e
cd "$(dirname "$0")"
mkdir -p thumbs

python3 - "$@" <<'PY'
import io, os, re, shutil, subprocess, sys
try:
    from PIL import Image, ImageOps
except ImportError:
    sys.exit("Pillow is not installed. Run: pip install pillow")

SHORT = 540
QUALITY = 72

files = sys.argv[1:]
if not files:
    data = open("gallery-data.js", encoding="utf-8").read()
    # only the photos list (stop at the videos list)
    photos_part = data.split("photos:", 1)[1].split("videos:", 1)[0]
    photos_part = "\n".join(l for l in photos_part.splitlines() if not l.strip().startswith("//"))
    files = re.findall(r'src:\s*"([^"]+)"', photos_part)

cjpeg = shutil.which("cjpeg")
made = 0
for src in files:
    src = src.strip()
    if not os.path.isfile(src):
        print("SKIP  not found:", src)
        continue
    im = Image.open(src)
    im = ImageOps.exif_transpose(im)  # honour any rotation tag, then drop it
    im = im.convert("RGB")
    w, h = im.size
    short = min(w, h)
    if short > SHORT:
        scale = SHORT / short
        im = im.resize((max(1, round(w * scale)), max(1, round(h * scale))), Image.LANCZOS)
    out = os.path.join("thumbs", os.path.basename(src))
    if cjpeg:
        ppm = io.BytesIO()
        im.save(ppm, "PPM")
        subprocess.run([cjpeg, "-quality", str(QUALITY), "-progressive", "-optimize", "-outfile", out],
                       input=ppm.getvalue(), check=True)
    else:
        im.save(out, "JPEG", quality=QUALITY, progressive=True, optimize=True, exif=b"")
    made += 1
    print("OK   ", out, "%dx%d" % im.size, "%d KB" % round(os.path.getsize(out) / 1024))
print("Done:", made, "thumbnail(s)")
PY
