"""argparse entry point:  mini-autopsy analyze --image <img> --out <dir> --modules all"""
import os
import sys
import time
import argparse

from . import __version__
from .core import run_analysis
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
    if args.modules.strip().lower() == "all":
        selected = list(mods.DEFAULT)
    else:
        selected = [m.strip() for m in args.modules.split(",") if m.strip()]
    opts = {
        "source_kind": args.source_type,
        "image": args.image,
        "out": args.out,
        "modules": selected,
        "hash": not args.no_hash_image,
        "case": args.case,
    }
    html_path, json_path, summary = run_analysis(opts, progress=_progress, log=print)
    print("[+] HTML report : %s" % html_path)
    print("[+] findings.json: %s" % json_path)
    print("[+] %s" % summary)
    print("[+] Done in %.1fs" % (time.time() - t0))


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="mini-autopsy",
        description="Tiny triage tool for raw/split disk images (CS 4065 NIST Hacking Case).",
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyze a disk image")
    a.add_argument("--image", required=True,
                   help="path to a raw dd image / first split part (NAME.001); or a folder "
                        "for --source-type logical; or a raw file for --source-type unalloc")
    a.add_argument("--source-type", default="disk", choices=["disk", "logical", "unalloc"],
                   help="disk image (default), logical files folder, or unallocated raw file")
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
