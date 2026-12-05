"""Signature carving with validation, and bifragment gap carving (BGC)."""
import shutil
import struct
import subprocess
import zlib

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def valid_png(data):
    """Check every chunk and its CRC-32, ending exactly at IEND."""
    if data[:8] != PNG_SIG:
        return False
    pos, first = 8, True
    while pos + 12 <= len(data):
        length, = struct.unpack_from(">I", data, pos)
        end = pos + 12 + length
        if end > len(data):
            return False
        kind = data[pos + 4:pos + 8]
        if first and kind != b"IHDR":
            return False
        if zlib.crc32(data[pos + 4:end - 4]) != struct.unpack_from(">I", data, end - 4)[0]:
            return False
        if kind == b"IEND":
            return end == len(data)
        pos, first = end, False
    return False


def valid_zip(data):
    """Open the archive and check the CRC of every member."""
    import io
    import zipfile
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return z.testzip() is None
    except Exception:
        return False


def valid_jpeg(data):
    """Strict decode with djpeg when available; None means 'not checked'."""
    if not shutil.which("djpeg"):
        return None
    r = subprocess.run(["djpeg"], input=data, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return r.returncode == 0 and not r.stderr


def valid_pdf(data):
    return True if b"obj" in data and b"%%EOF" in data[-8:] else False


# name: (header, footer, bytes after the footer, validator, size limit)
TYPES = {
    "jpg": (b"\xff\xd8\xff", b"\xff\xd9", 0, valid_jpeg, 20 << 20),
    "png": (PNG_SIG, b"IEND\xaeB`\x82", 0, valid_png, 20 << 20),
    "pdf": (b"%PDF-", b"%%EOF", 0, valid_pdf, 50 << 20),
    "zip": (b"PK\x03\x04", b"PK\x05\x06", 18, valid_zip, 50 << 20),
}


def _footers(img, header_at, footer, extra, limit, wanted=8):
    pos, found = header_at + 1, 0
    while found < wanted:
        pos = img.find(footer, pos, header_at + limit)
        if pos < 0:
            return
        yield pos + len(footer) + extra
        pos += 1
        found += 1


def bifragment(img, start, end, check, block=512, max_blocks=400):
    """BGC (Garfinkel 2007): cut one gap of whole blocks between header and
    footer. Returns (data, (gap_start, gap_end)) or (None, None)."""
    first = start // block + 1
    last = (end - 1) // block
    if last - first > max_blocks:
        return None, None
    for gap in range(1, last - first + 1):
        for cut in range(first, last - gap + 1):
            a, b = cut * block, (cut + gap) * block
            candidate = img[start:a] + img[b:end]
            if check(candidate):
                return candidate, (a, b)
    return None, None


def carve(img, kinds=("jpg", "png", "pdf", "zip"), block=512, gap_carving=True, progress=None):
    """Find files by content. Only headers at the start of a block are used.
    Returns a list of {type, offset, size, method, status, data}."""
    results = []
    for kind in kinds:
        header, footer, extra, check, limit = TYPES[kind]
        pos = img.find(header)
        covered = 0
        while pos >= 0:
            if pos % block == 0 and pos >= covered:
                if progress:
                    progress(f"{kind} header at offset {pos}")
                item = _carve_one(img, kind, pos, footer, extra, check, limit, block, gap_carving)
                if item:
                    results.append(item)
                    if item["status"] == "validated" and item["method"] == "contiguous":
                        covered = pos + item["size"]
            pos = img.find(header, pos + 1)
    return sorted(results, key=lambda r: r["offset"])


def _carve_one(img, kind, pos, footer, extra, check, limit, block, gap_carving):
    ends = list(_footers(img, pos, footer, extra, limit))
    if not ends:
        return None
    base = {"type": kind, "offset": pos}
    for end in ends:
        data = img[pos:end]
        verdict = check(data)
        if verdict is None:
            return dict(base, size=len(data), data=data, method="contiguous",
                        status="not validated (djpeg not installed)")
        if verdict:
            return dict(base, size=len(data), data=data, method="contiguous", status="validated")
    # Gap carving only for formats whose validator can reject a wrong join.
    if gap_carving and kind in ("png", "zip", "jpg"):
        for end in ends[:3]:
            data, gap = bifragment(img, pos, end, check, block)
            if data is not None:
                status = "validated" if kind != "jpg" else "decodes; check the picture by eye"
                return dict(base, size=len(data), data=data, status=status,
                            method=f"gap carving (removed bytes {gap[0]}-{gap[1]})")
    data = img[pos:ends[0]]
    return dict(base, size=len(data), data=data, method="contiguous", status="FAILED validation")
