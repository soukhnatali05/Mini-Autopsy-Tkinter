"""argparse entry point:  mini-autopsy analyze --image <img> --out <dir> --modules all"""
import os
import sys
import time
import argparse

from . import __version__
from .image import Image
from .custody import Custody
from .report import render
from . import modules as mods


_last_pct = [-1]


def _progress(done, total):
    pct = int(100.0 * done / total) if total else 0
    if pct != _last_pct[0]:
        _last_pct[0] = pct
        sys.stdout.write("\r    hashing… %3d%%" % pct)
        sys.stdout.flush()


def cmd_analyze(args):
    t0 = time.time()
    print("mini-autopsy v%s" % __version__)
    print("[*] Opening image: %s" % args.image)
    image = Image(args.image)
    print("    %d partition(s); NTFS at byte offset %d; %.2f GB"
          % (len(image.partitions), image.fs_offset, image.size / 1e9))

    out = args.out
    os.makedirs(out, exist_ok=True)
    custody = Custody(os.path.join(out, "chain_of_custody.json"))
    custody.log("open-image", "+".join(os.path.basename(p) for p in image.parts),
                size_bytes=image.size, partitions=len(image.partitions))

    if args.modules.strip().lower() == "all":
        selected = list(mods.DEFAULT)
    else:
        selected = [m.strip() for m in args.modules.split(",") if m.strip()]

    img_hash = {}
    if not args.no_hash_image:
        print("[*] Hashing image for chain of custody…")
        img_hash = custody.hash_image(image, progress=_progress)
        print("\r    MD5    = %s        " % img_hash["md5"])
        print("    SHA256 = %s" % img_hash["sha256"])

    results = []
    for name in selected:
        mod = mods.ALL.get(name)
        if not mod:
            print("[!] unknown module: %s" % name)
            continue
        print("[*] Running module: %s" % name)
        try:
            results.append(mod.run(image, custody, out))
        except Exception as e:
            print("    [!] module %s failed: %s" % (name, e))

    html_path, json_path = render(out, args.case, image, img_hash, results, custody, selected)
    custody.save()
    print("[+] HTML report : %s" % html_path)
    print("[+] findings.json: %s" % json_path)
    print("[+] custody log : %s" % custody.log_path)
    print("[+] Done in %.1fs" % (time.time() - t0))


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="mini-autopsy",
        description="Tiny triage tool for raw/split disk images (CS 4065 NIST Hacking Case).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyze a disk image")
    a.add_argument("--image", required=True,
                   help="path to a raw dd image, the first split part (NAME.001), or a glob")
    a.add_argument("--out", default="./report", help="output directory (default: ./report)")
    a.add_argument("--modules", default="all",
                   help='"all" (registry,identity,recycle,deleted) or a comma list; add "carve" explicitly')
    a.add_argument("--case", default="NIST Hacking Case", help="case name for the report header")
    a.add_argument("--no-hash-image", action="store_true",
                   help="skip the full-image MD5/SHA-256 (faster for testing)")
    a.set_defaults(func=cmd_analyze)

    g = sub.add_parser("gui", help="launch the desktop app (point-and-click)")
    g.set_defaults(func=lambda args: _launch_gui())

    args = p.parse_args(argv)
    args.func(args)


def _launch_gui():
    from .gui import main as gui_main
    gui_main()


if __name__ == "__main__":
    main()
