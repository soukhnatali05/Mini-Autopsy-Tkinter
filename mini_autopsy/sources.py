"""Alternate data-source types (besides a full disk image):

  * RawSource        — an "Unallocated Space Image File": a flat raw blob we
                       only signature-carve (no filesystem).
  * logical_analyze  — "Logical Files": a real folder on disk; we list + hash
                       the files and build an image gallery from them.

Both produce results in the same shape the report renderer expects.
"""
import os


class _RawImg:
    def __init__(self, path):
        self.path = path
        self._size = os.path.getsize(path)

    def get_size(self):
        return self._size

    def read(self, offset, size):
        with open(self.path, "rb") as f:
            f.seek(offset)
            return f.read(size)


class RawSource:
    """Raw/unallocated image: supports only img.read (used by the carver)."""

    def __init__(self, path):
        self.parts = [path]
        self.img = _RawImg(path)
        self.size = self.img.get_size()
        self.partitions = []
        self.fs = None
        self.fs_offset = 0

    def exists(self, path):
        return False

    def read_file(self, path):
        raise FileNotFoundError(path)


class _LogicalImageLike:
    """Minimal stand-in so report.render can describe a logical source."""
    def __init__(self, folder, total):
        self.parts = [folder]
        self.size = total
        self.partitions = []


def logical_analyze(folder, custody, out, log=lambda s: None):
    """Walk a real folder: list + hash files, and build an image gallery."""
    from .modules.carve import _keep
    os.makedirs(os.path.join(out, "carved", "thumbs"), exist_ok=True)

    files = []
    total = 0
    for root, _dirs, names in os.walk(folder):
        for n in names:
            p = os.path.join(root, n)
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            files.append((p, sz))
            total += sz
    log("[*] %d files, %.2f MB" % (len(files), total / 1e6))

    rows = [[os.path.basename(p), sz, os.path.relpath(p, folder)] for p, sz in files]

    seen = set()
    gallery = []
    for p, sz in sorted(files, key=lambda x: -x[1]):
        if len(gallery) >= 48:
            break
        if not p.lower().endswith((".jpg", ".jpeg", ".png", ".gif", ".bmp")):
            continue
        if sz < 2048 or sz > 4 * 1024 * 1024:
            continue
        try:
            with open(p, "rb") as fh:
                blob = fh.read()
        except OSError:
            continue
        stem = "lf_%08x" % (hash(p) & 0xffffffff)
        item = _keep(blob, out, os.path.join(out, "carved", "thumbs"), stem,
                     os.path.relpath(p, folder), seen)
        if item:
            custody.hash_bytes("file:" + os.path.basename(p), blob)
            gallery.append(item)

    results = [
        {"module": "files", "title": "Logical files",
         "stats": {"files": len(files), "total_bytes": total},
         "findings": [{"label": "Files found", "value": str(len(files)), "detail": folder}],
         "tables": [{"name": "Files (%d)" % len(files),
                     "columns": ["Name", "Size", "Relative path"], "rows": rows}]},
        {"module": "carve", "title": "Recovered images (gallery)",
         "stats": {"images_recovered": len(gallery)},
         "findings": [{"label": "Images recovered", "value": str(len(gallery)),
                       "detail": "decodable images found among the logical files"}],
         "images": gallery,
         "tables": [{"name": "Recovered images (%d)" % len(gallery),
                     "columns": ["Dimensions", "Source"],
                     "rows": [[im["dim"], im["label"]] for im in gallery]}]},
    ]
    return results, _LogicalImageLike(folder, total)
