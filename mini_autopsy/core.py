"""Shared analysis pipeline used by both the CLI and the GUI.

opts = {
  "source_kind": "disk" | "logical" | "unalloc",
  "image": <path to image / folder / raw file>,
  "out": <output dir>,
  "modules": [names],      # for disk sources
  "hash": bool,            # hash the image for chain of custody
  "case": <case name>,
}
"""
import os

from .custody import Custody
from .report import render
from . import modules as mods
from .sources import RawSource, logical_analyze

SOURCE_KINDS = {
    "disk": "Disk Image or VM File",
    "logical": "Logical Files (folder)",
    "unalloc": "Unallocated Space Image File",
}


KNOWN_MD5 = "aee4fcd9301c03b3b054623ca261959a"


def _summary(results, img_hash):
    stats = {k: v for r in results for k, v in r.get("stats", {}).items()}
    bits = []
    for key, lbl in [("deleted_files", "deleted"), ("recycled_executables", "recycled exes"),
                     ("accounts", "accounts"), ("images_recovered", "images"), ("files", "files")]:
        if key in stats:
            bits.append("%d %s" % (stats[key], lbl))
    if img_hash.get("md5") == KNOWN_MD5:
        bits.append("MD5 ✓")
    return "  ·  ".join(bits) if bits else "analysis complete"


def run_analysis(opts, progress=None, log=None):
    log = log or (lambda s: None)
    kind = opts.get("source_kind", "disk")
    out = opts["out"]
    os.makedirs(out, exist_ok=True)
    custody = Custody(os.path.join(out, "chain_of_custody.json"))
    custody.log("source", SOURCE_KINDS.get(kind, kind), path=opts["image"])
    img_hash = {}

    if kind == "disk":
        from .image import Image
        image = Image(opts["image"])
        log("[*] %d partition(s); NTFS at offset %d; %.2f GB"
            % (len(image.partitions), image.fs_offset, image.size / 1e9))
        if opts.get("hash"):
            log("[*] hashing image…")
            img_hash = custody.hash_image(image, progress=progress)
            log("[+] MD5 = " + img_hash["md5"])
        results = []
        for name in opts.get("modules", []):
            m = mods.ALL.get(name)
            if not m:
                continue
            log("[*] module: " + name)
            results.append(m.run(image, custody, out))
        modlist = opts.get("modules", [])

    elif kind == "unalloc":
        src = RawSource(opts["image"])
        log("[*] raw source: %.2f GB (carving only)" % (src.size / 1e9))
        if opts.get("hash"):
            img_hash = custody.hash_image(src, progress=progress)
            log("[+] MD5 = " + img_hash["md5"])
        log("[*] module: carve")
        results = [mods.ALL["carve"].run(src, custody, out)]
        image = src
        modlist = ["carve"]

    elif kind == "logical":
        log("[*] logical files: " + opts["image"])
        results, image = logical_analyze(opts["image"], custody, out, log)
        modlist = [r["module"] for r in results]

    else:
        raise ValueError("unknown source_kind: %s" % kind)

    html, js = render(out, opts.get("case", "Case"), image, img_hash, results, custody, modlist)
    custody.save()
    return html, js, _summary(results, img_hash)
