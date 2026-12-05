"""Command line interface."""
import argparse

from .case import Case
from .core import hash_file


def show(headers, rows):
    rows = [[str(v) for v in r] for r in rows]
    widths = [min(max([len(h)] + [len(r[i]) for r in rows]), 64) for i, h in enumerate(headers)]
    for r in [headers] + rows:
        print("  ".join(v[:w].ljust(w) for v, w in zip(r, widths)).rstrip())


def main(argv=None):
    p = argparse.ArgumentParser(prog="forensix", description="Read-only digital forensics tool")
    p.add_argument("-o", "--output", default="case_output")
    sub = p.add_subparsers(dest="cmd")
    for name, args in [("hash", ["file"]), ("acquire", ["source", "destination"]),
                       ("volumes", ["image"]), ("list", ["image"]), ("recover", ["image"]),
                       ("carve", ["image"]), ("usb", ["logfile"]), ("analyze", ["image"]), ("gui", [])]:
        s = sub.add_parser(name)
        for a in args:
            s.add_argument(a)
    a = p.parse_args(argv)
    if a.cmd in (None, "gui"):
        from .gui import run
        return run()
    if a.cmd == "hash":
        md5, sha, size = hash_file(a.file)
        return print(f"size    {size}\nMD5     {md5}\nSHA-256 {sha}")
    case = Case(a.output)
    if a.cmd == "acquire":
        r = case.acquire(a.source, a.destination)
        print(f"bytes {r['size']}\nSHA-256 {r['sha256']}\nverified {r['verified']}")
    elif a.cmd == "usb":
        case.usb_log(a.logfile)
        show(*case.sections["USB connections and removals"][1:])
    else:
        case.open(a.image)
        if a.cmd == "volumes":
            show(*case.sections["Volumes"][1:])
        if a.cmd == "list":
            case.list_files()
            show(*case.sections["Files"][1:])
        if a.cmd in ("recover", "analyze"):
            show(["Original path", "Bytes", "Saved as", "SHA-256", "Note"], case.recover())
        if a.cmd in ("carve", "analyze"):
            show(["Offset", "Type", "Bytes", "Method", "Status", "Saved as", "SHA-256"], case.carve())
        print("evidence unchanged:", case.verify())
    print("report:", case.report())
