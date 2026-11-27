"""Image backend: open a raw dd image or a split raw image (…001, …002, …)
with pytsk3, enumerate the partition table, and expose the main NTFS
filesystem plus a few convenience helpers.
"""
import os
import glob
import pytsk3


class SplitImg(pytsk3.Img_Info):
    """A pytsk3 image that transparently spans an ordered list of split parts
    (e.g. SCHARDT.001 .. SCHARDT.008) as if they were one contiguous image."""

    def __init__(self, files):
        self._parts = []
        offset = 0
        for f in files:
            size = os.path.getsize(f)
            self._parts.append((f, offset, size))
            offset += size
        self._size = offset
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def get_size(self):
        return self._size

    def read(self, offset, size):
        out = bytearray()
        for path, part_off, part_size in self._parts:
            start = max(offset, part_off)
            end = min(offset + size, part_off + part_size)
            if start < end:
                with open(path, "rb") as fh:
                    fh.seek(start - part_off)
                    out += fh.read(end - start)
        return bytes(out)

    def close(self):
        pass


def resolve_parts(image_path):
    """Return the ordered list of on-disk parts backing *image_path*.

    Accepts a glob, the first part of a split set (NAME.001), or a single
    raw dd file.
    """
    if any(ch in image_path for ch in "*?["):
        return sorted(glob.glob(image_path))
    base, ext = os.path.splitext(image_path)
    if len(ext) > 1 and ext[1:].isdigit():
        parts = sorted(glob.glob(base + ".[0-9][0-9][0-9]"))
        if parts:
            return parts
    return [image_path]


class Image:
    """Opened image + NTFS filesystem, with small helpers used by modules."""

    def __init__(self, image_path):
        self.parts = resolve_parts(image_path)
        if not self.parts or not all(os.path.exists(p) for p in self.parts):
            raise FileNotFoundError("No readable image parts for %r" % image_path)
        self.img = SplitImg(self.parts)
        self.size = self.img.get_size()
        self.partitions = []
        self.fs_offset = None
        self.fs = None
        self._load()

    def _load(self):
        try:
            vol = pytsk3.Volume_Info(self.img)
            for p in vol:
                desc = p.desc.decode(errors="ignore") if isinstance(p.desc, bytes) else str(p.desc)
                self.partitions.append(
                    {"addr": p.addr, "start_sector": p.start, "sectors": p.len, "desc": desc}
                )
                # first large partition = the main NTFS volume
                if p.len > 100000 and self.fs_offset is None:
                    self.fs_offset = p.start * 512
        except Exception:
            self.fs_offset = None
        if self.fs_offset is None:
            self.fs_offset = 0
        self.fs = pytsk3.FS_Info(self.img, offset=self.fs_offset)

    # ---- file helpers -------------------------------------------------
    def read_file(self, path):
        f = self.fs.open(path)
        return f.read_random(0, f.info.meta.size)

    def exists(self, path):
        try:
            self.fs.open(path)
            return True
        except Exception:
            return False

    def extract(self, path, out_path):
        """Extract a file from the image to *out_path*; returns its bytes."""
        data = self.read_file(path)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "wb") as o:
            o.write(data)
        return data
