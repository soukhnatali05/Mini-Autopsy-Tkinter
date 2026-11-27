"""Deleted-files module: recursively walk the filesystem and count the
directory entries the filesystem still reports as deleted (name flag is
UNALLOCATED). This mirrors Autopsy's "Deleted Files -> File System" view.
"""
import pytsk3

NAME = "deleted"
TITLE = "Deleted files reported by the filesystem"

MAX_DEPTH = 12
MAX_ROWS = 5000   # cap rows kept for the table


def run(image, custody, workdir):
    deleted_count = 0
    scanned = 0
    rows = []
    visited = set()

    def walk(directory, path, depth):
        nonlocal deleted_count, scanned
        if depth > MAX_DEPTH:
            return
        for entry in directory:
            try:
                name = entry.info.name.name.decode(errors="ignore")
            except Exception:
                continue
            if name in (".", ".."):
                continue
            scanned += 1
            meta = entry.info.meta
            is_dir = bool(meta) and meta.type == pytsk3.TSK_FS_META_TYPE_DIR
            allocated = entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC
            if not allocated:
                deleted_count += 1
                if len(rows) < MAX_ROWS:
                    size = meta.size if meta else 0
                    rows.append([name, ("dir" if is_dir else "file"), size, (path + "/" + name) or "/"])
            if is_dir and meta and meta.addr not in visited:
                visited.add(meta.addr)
                try:
                    walk(entry.as_directory(), path + "/" + name, depth + 1)
                except Exception:
                    pass

    try:
        root = image.fs.open_dir(path="/")
        walk(root, "", 0)
    except Exception:
        pass

    findings = [
        {"label": "Files reported deleted (filesystem)", "value": str(deleted_count),
         "detail": "directory entries flagged UNALLOCATED; %d entries scanned" % scanned},
    ]
    tables = [{
        "name": "Deleted files (%d)" % deleted_count,
        "columns": ["Name", "Type", "Size", "Path"],
        "rows": rows,
    }]
    return {"module": NAME, "title": TITLE, "findings": findings, "tables": tables,
            "stats": {"deleted_files": deleted_count, "entries_scanned": scanned}}
