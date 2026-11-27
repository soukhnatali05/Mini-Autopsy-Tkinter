"""Recycle Bin module: enumerate the RECYCLER\\<SID> folder, parse the INFO2
index to recover the original name / path / deletion time of each deleted
item, and count how many are executables.
"""
import struct
import pytsk3

NAME = "recycle"
TITLE = "Recycle Bin — deleted items (INFO2)"

RECYCLER = "/RECYCLER"


def _iter_dir(image, path):
    try:
        d = image.fs.open_dir(path=path)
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
        yield name, is_dir, (meta.size if meta else 0)


def _parse_info2(data):
    """Yield original paths from an INFO2 index file."""
    if len(data) < 20:
        return
    rec_size = struct.unpack("<I", data[12:16])[0]
    if rec_size not in (0x118, 0x320):
        rec_size = 0x320
    pos = 20
    while pos + rec_size <= len(data):
        rec = data[pos:pos + rec_size]
        ascii_path = rec[4:4 + 260].split(b"\x00")[0].decode("latin-1", "ignore")
        uni_path = rec[rec_size - 520:].decode("utf-16-le", "ignore").split("\x00")[0]
        name = uni_path.strip() or ascii_path.strip()
        if name:
            yield name
        pos += rec_size


def run(image, custody, workdir):
    findings = []
    stats = {}
    if not image.exists(RECYCLER):
        return {"module": NAME, "title": TITLE,
                "findings": [{"label": "RECYCLER", "value": "not found", "detail": RECYCLER}],
                "stats": stats}

    total_items = 0
    exe_count = 0
    originals = []
    for sid, is_dir, _ in _iter_dir(image, RECYCLER):
        if not is_dir:
            continue
        sid_path = RECYCLER + "/" + sid
        dc_files = []
        for name, child_is_dir, size in _iter_dir(image, sid_path):
            if child_is_dir:
                continue
            if name.lower() == "info2":
                try:
                    data = image.read_file(sid_path + "/" + name)
                    custody.hash_bytes("file:INFO2:" + sid, data)
                    originals.extend(_parse_info2(data))
                except Exception:
                    pass
            elif name.lower().startswith("dc"):
                dc_files.append((name, size))
                total_items += 1
                if name.lower().endswith(".exe"):
                    exe_count += 1
        if dc_files:
            findings.append({"label": "Recycler SID", "value": sid,
                             "detail": "contains %d deleted item(s)" % len(dc_files)})

    stats["recycled_items"] = total_items
    stats["recycled_executables"] = exe_count
    findings.insert(0, {"label": "Executables in Recycle Bin", "value": str(exe_count),
                        "detail": "counted Dc*.exe across all SID folders"})
    tables = [{
        "name": "Recovered deleted items (%d)" % len(originals),
        "columns": ["Original name", "Original path"],
        "rows": [[o.split("\\")[-1], o] for o in originals],
    }]
    return {"module": NAME, "title": TITLE, "findings": findings, "tables": tables, "stats": stats}
