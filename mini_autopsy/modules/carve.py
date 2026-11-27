"""Image-recovery module -> a thumbnail gallery.

Two sources, both validated with Pillow so only genuinely decodable images
are kept (and cleanly re-saved):

  1. intact image files pulled out of the filesystem (user folders, cache);
  2. images carved from the raw image by JPEG/PNG signature (recovers
     deleted / unallocated pictures).

Each kept image gets a 170px thumbnail; the report renders them as a gallery
you can click through. Bounded by scan_limit / max_images for a quick run.
"""
import io
import os
import hashlib
import pytsk3

try:
    from PIL import Image as PILImage, ImageFile
    ImageFile.LOAD_TRUNCATED_IMAGES = True
    HAVE_PIL = True
except Exception:
    HAVE_PIL = False

NAME = "carve"
TITLE = "Recovered images (gallery)"

EXTS = (".jpg", ".jpeg", ".png", ".gif", ".bmp")
# user / browsing areas first — the forensically interesting pictures
USER_DIRS = [
    "/Documents and Settings/Mr. Evil",
    "/My Documents",
    "/Documents and Settings/All Users/Documents",
]

JPEG_SOI = b"\xff\xd8\xff"
PNG_SIG = b"\x89PNG\r\n\x1a\n"

THUMB = 170
MIN_DIM = 100          # skip tiny icons / UI glyphs
MAX_IMAGES = 48
FS_SLOTS = 34          # reserve the rest for carved (deleted/unallocated) images
MAX_BLOB = 4 * 1024 * 1024
SCAN_LIMIT = 400 * 1024 * 1024
CHUNK = 16 * 1024 * 1024
OVERLAP = 2 * 1024 * 1024


def _keep(blob, out_dir, thumbs_dir, stem, label, seen):
    """Validate a candidate image; if good, save a clean copy + thumbnail.
    Returns a gallery dict or None."""
    if not HAVE_PIL:
        return None
    try:
        im = PILImage.open(io.BytesIO(blob))
        im.load()
    except Exception:
        return None
    w, h = im.size
    if w < MIN_DIM or h < MIN_DIM:
        return None
    key = (w, h, hashlib.md5(blob[:4096]).hexdigest())
    if key in seen:
        return None
    seen.add(key)
    rgb = im.convert("RGB")
    full_rel = os.path.join("carved", stem + ".png")
    rgb.save(os.path.join(out_dir, full_rel))
    th = rgb.copy()
    th.thumbnail((THUMB, THUMB))
    thumb_rel = os.path.join("carved", "thumbs", stem + ".png")
    th.save(os.path.join(out_dir, thumb_rel))
    return {"label": label, "dim": "%dx%d" % (w, h),
            "full": full_rel.replace("\\", "/"), "thumb": thumb_rel.replace("\\", "/")}


def _walk_files(image, base, depth=0, cap=4000):
    """Yield (path, size) for files under base (bounded)."""
    try:
        d = image.fs.open_dir(path=base)
    except Exception:
        return
    for entry in d:
        try:
            name = entry.info.name.name.decode(errors="ignore")
        except Exception:
            continue
        if name in (".", ".."):
            continue
        meta = entry.info.meta
        is_dir = bool(meta) and meta.type == pytsk3.TSK_FS_META_TYPE_DIR
        path = base + "/" + name
        if is_dir and depth < 8:
            yield from _walk_files(image, path, depth + 1, cap)
        elif meta and name.lower().endswith(EXTS):
            yield path, meta.size


def run(image, custody, workdir):
    out_dir = workdir
    os.makedirs(os.path.join(out_dir, "carved", "thumbs"), exist_ok=True)
    seen = set()
    gallery = []
    from_fs = 0
    from_carve = 0

    if not HAVE_PIL:
        return {"module": NAME, "title": TITLE,
                "findings": [{"label": "Pillow not installed", "value": "gallery skipped",
                              "detail": "pip install pillow to enable the image gallery"}],
                "stats": {}, "images": []}

    # ---- 1) intact image files from the filesystem (largest first) ----
    candidates = []
    for base in USER_DIRS:
        if image.exists(base):
            for path, size in _walk_files(image, base):
                if 2048 <= size <= MAX_BLOB:
                    candidates.append((size, path))
    candidates.sort(reverse=True)   # biggest images win the slots
    for size, path in candidates:
        if from_fs >= FS_SLOTS:
            break
        try:
            blob = image.read_file(path)
        except Exception:
            continue
        stem = "fs_%08x" % (hash(path) & 0xffffffff)
        item = _keep(blob, out_dir, os.path.join(out_dir, "carved", "thumbs"),
                     stem, path, seen)
        if item:
            custody.hash_bytes("image:" + os.path.basename(path), blob)
            gallery.append(item)
            from_fs += 1

    # ---- 2) signature carving from the raw image (deleted/unallocated) ----
    size = min(image.size, SCAN_LIMIT)
    buf = b""
    base = 0
    offset = 0
    while offset < size and len(gallery) < MAX_IMAGES:
        data = image.img.read(offset, min(CHUNK, size - offset))
        if not data:
            break
        buf += data
        for sig in (JPEG_SOI, PNG_SIG):
            i = 0
            while len(gallery) < MAX_IMAGES:
                s = buf.find(sig, i)
                if s < 0:
                    break
                blob = buf[s:s + MAX_BLOB]
                stem = "carve_%08x" % (base + s)
                item = _keep(blob, out_dir, os.path.join(out_dir, "carved", "thumbs"),
                             stem, "carved @ 0x%08x" % (base + s), seen)
                if item:
                    gallery.append(item)
                    from_carve += 1
                i = s + 3
        keep = min(OVERLAP, len(buf))
        base += len(buf) - keep
        buf = buf[-keep:]
        offset += len(data)

    findings = [{"label": "Images recovered", "value": str(len(gallery)),
                 "detail": "%d from filesystem, %d carved from raw image" % (from_fs, from_carve)}]
    tables = [{
        "name": "Recovered images (%d)" % len(gallery),
        "columns": ["Dimensions", "Source"],
        "rows": [[im["dim"], im["label"]] for im in gallery],
    }]
    return {"module": NAME, "title": TITLE, "findings": findings, "tables": tables,
            "stats": {"images_recovered": len(gallery), "images_from_fs": from_fs,
                      "images_carved": from_carve}, "images": gallery}
