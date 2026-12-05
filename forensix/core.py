"""Evidence access, hashing, imaging and the audit log."""
import hashlib
import mmap
import os
import time

CHUNK = 1024 * 1024


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


class AuditLog:
    """Append-only record of what the examiner did (chain of custody)."""

    def __init__(self, path=None):
        self.path = path
        self.lines = []

    def add(self, text):
        line = f"{now()}  {text}"
        self.lines.append(line)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")


def open_image(path):
    """Map an image file read-only. The evidence can never be modified."""
    with open(path, "rb") as f:
        if os.path.getsize(path) == 0:
            raise ValueError("the image file is empty")
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)


def hash_file(path):
    """Return (md5, sha256, size) of a file, read in chunks."""
    md5, sha, size = hashlib.md5(), hashlib.sha256(), 0
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            md5.update(block)
            sha.update(block)
            size += len(block)
    return md5.hexdigest(), sha.hexdigest(), size


def acquire(source, destination):
    """Bit-for-bit copy of a file or device, then verify by re-reading the copy.
    On Windows a volume such as \\\\.\\F: can be the source (run as administrator)."""
    if os.path.exists(destination):
        raise FileExistsError("destination already exists; it will not be overwritten")
    md5, sha, size = hashlib.md5(), hashlib.sha256(), 0
    with open(source, "rb", buffering=0) as src, open(destination, "xb") as dst:
        while True:
            block = src.read(CHUNK)
            if not block:
                break
            dst.write(block)
            md5.update(block)
            sha.update(block)
            size += len(block)
    copy_md5, copy_sha, copy_size = hash_file(destination)
    return {"size": size, "md5": md5.hexdigest(), "sha256": sha.hexdigest(),
            "verified": (copy_sha, copy_md5, copy_size) == (sha.hexdigest(), md5.hexdigest(), size)}


def safe_name(name):
    """A file name taken from evidence must never escape the output folder."""
    cleaned = "".join(c if c.isalnum() or c in " ._-()" else "_" for c in name)
    return cleaned.strip(" .") or "unnamed"


def save(folder, name, data):
    """Save recovered bytes without overwriting. Returns (path, sha256)."""
    os.makedirs(folder, exist_ok=True)
    base, ext = os.path.splitext(safe_name(name))
    path, n = os.path.join(folder, base + ext), 1
    while os.path.exists(path):
        path, n = os.path.join(folder, f"{base}_{n}{ext}"), n + 1
    with open(path, "xb") as f:
        f.write(data)
    return path, hashlib.sha256(data).hexdigest()
