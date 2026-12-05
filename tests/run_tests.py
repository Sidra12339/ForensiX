"""Run ForensiX on the test images and compare every result with the originals.
Usage: python3 run_tests.py IMAGE_FOLDER OUTPUT_FOLDER"""
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from forensix.case import Case  # noqa: E402

work, out = sys.argv[1], sys.argv[2]
truth = {}
with open(os.path.join(work, "truth.sha256")) as f:
    for line in f:
        sha, name = line.rstrip("\n").split("  ", 1)
        truth[name] = sha
results = {}
for image in ["fat32.img", "ntfs.img", "disk_mbr.img", "gap_png.img", "gap_jpg.img"]:
    case = Case(os.path.join(out, image[:-4]), image, "test")
    t = time.time()
    volumes = case.open(os.path.join(work, image))
    rec, car = [], []
    if image.startswith(("fat", "ntfs", "disk")):
        rec = [{"path": r[0], "size": r[1], "exact": r[3] in truth.values(), "note": r[4]} for r in case.recover()]
    if not image.startswith("disk"):
        car = [{"type": r[1], "offset": r[0], "size": r[2], "method": r[3], "status": r[4],
                "exact": r[6] in truth.values()} for r in case.carve()]
    unchanged = case.verify()
    case.report()
    results[image] = {"volumes": [v["fs"] for v in volumes], "recovered": rec, "carved": car,
                      "unchanged": unchanged, "seconds": round(time.time() - t, 2)}
    print(f"\n== {image}  volumes={results[image]['volumes']}  unchanged={unchanged}  {results[image]['seconds']} s")
    for r in rec:
        print("  recover", r)
    for r in car:
        print("  carve  ", r)
with open(os.path.join(out, "results.json"), "w") as f:
    json.dump(results, f, indent=1)
