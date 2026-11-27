"""Carve module: recover JPEG and PNG images by header/footer signatures.

Scanning a multi-GB image byte-by-byte in Python is slow, so this module is
deliberately bounded (scan_limit / max_files) and is opt-in rather than part
of the default run. It demonstrates signature-based file carving; raise the
caps for an exhaustive sweep.
"""
import os

NAME = "carve"
TITLE = "File carving — JPEG / PNG from image"

JPEG_SOI = b"\xff\xd8\xff"
JPEG_EOI = b"\xff\xd9"
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_END = b"IEND\xaeB`\x82"

SCAN_LIMIT = 512 * 1024 * 1024   # bytes of the image to scan
MAX_FILES = 40
MAX_CARVE = 20 * 1024 * 1024     # cap a single carved file at 20 MB
CHUNK = 16 * 1024 * 1024
OVERLAP = 1 * 1024 * 1024


def run(image, custody, workdir):
    out_dir = os.path.join(workdir, "carved")
    os.makedirs(out_dir, exist_ok=True)
    size = min(image.size, SCAN_LIMIT)
    buf = b""
    base = 0
    carved = {"jpg": 0, "png": 0}
    findings = []

    offset = 0
    while offset < size and sum(carved.values()) < MAX_FILES:
        want = min(CHUNK, size - offset)
        data = image.img.read(offset, want)
        if not data:
            break
        buf = buf + data
        # --- JPEG ---
        i = 0
        while True:
            s = buf.find(JPEG_SOI, i)
            if s < 0:
                break
            e = buf.find(JPEG_EOI, s + 3)
            if e < 0:
                break
            if e + 2 - s <= MAX_CARVE and carved["jpg"] + carved["png"] < MAX_FILES:
                blob = buf[s:e + 2]
                name = "carved_%08x.jpg" % (base + s)
                with open(os.path.join(out_dir, name), "wb") as o:
                    o.write(blob)
                custody.hash_bytes("carved:" + name, blob)
                carved["jpg"] += 1
            i = e + 2
        # --- PNG ---
        i = 0
        while True:
            s = buf.find(PNG_SIG, i)
            if s < 0:
                break
            e = buf.find(PNG_END, s + 8)
            if e < 0:
                break
            if carved["jpg"] + carved["png"] < MAX_FILES:
                blob = buf[s:e + 8]
                name = "carved_%08x.png" % (base + s)
                with open(os.path.join(out_dir, name), "wb") as o:
                    o.write(blob)
                custody.hash_bytes("carved:" + name, blob)
                carved["png"] += 1
            i = e + 8
        # keep a tail overlap so signatures spanning a chunk boundary survive
        keep = min(OVERLAP, len(buf))
        base += len(buf) - keep
        buf = buf[-keep:]
        offset += want

    findings.append({"label": "Images carved", "value": "%d JPEG, %d PNG" % (carved["jpg"], carved["png"]),
                     "detail": "scanned %d MiB (bounded); output in carved/" % (size // (1024 * 1024))})
    return {"module": NAME, "title": TITLE, "findings": findings,
            "stats": {"carved_jpg": carved["jpg"], "carved_png": carved["png"]}}
