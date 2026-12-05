"""Volume analysis: MBR and GPT partition tables."""
import struct
import uuid

SECTOR = 512
TYPES = {0x01: "FAT12", 0x04: "FAT16", 0x06: "FAT16", 0x07: "NTFS/exFAT",
         0x0B: "FAT32", 0x0C: "FAT32 (LBA)", 0x83: "Linux", 0xEE: "GPT protective"}


def detect_fs(img, offset):
    """Identify a file system from its boot sector."""
    boot = img[offset:offset + SECTOR]
    if len(boot) < SECTOR:
        return None
    if boot[3:11] == b"NTFS    ":
        return "NTFS"
    if boot[82:90] == b"FAT32   ":
        return "FAT32"
    return None


def find_volumes(img):
    """Return a list of volumes: {index, start (bytes), sectors, type, fs}."""
    fs = detect_fs(img, 0)
    if fs:                                   # no partition table
        return [{"index": 0, "start": 0, "sectors": len(img) // SECTOR,
                 "type": "whole image", "fs": fs}]
    if len(img) < SECTOR or img[510:512] != b"\x55\xaa":
        return []
    entries = []
    for i in range(4):
        e = img[446 + 16 * i:462 + 16 * i]
        ptype = e[4]
        start, count = struct.unpack_from("<II", e, 8)
        if ptype and count:
            entries.append((ptype, start, count))
    if any(t == 0xEE for t, _, _ in entries):
        return _gpt(img)
    return [{"index": n, "start": s * SECTOR, "sectors": c,
             "type": TYPES.get(t, f"type 0x{t:02X}"), "fs": detect_fs(img, s * SECTOR)}
            for n, (t, s, c) in enumerate(entries, 1)]


def _gpt(img):
    head = img[SECTOR:2 * SECTOR]
    if head[:8] != b"EFI PART":
        return []
    table, count, size = struct.unpack_from("<QII", head, 72)
    out = []
    for i in range(min(count, 128)):
        pos = table * SECTOR + i * size
        e = img[pos:pos + size]
        if len(e) < 128 or e[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        out.append({"index": len(out) + 1, "start": first * SECTOR,
                    "sectors": last - first + 1,
                    "type": "GPT " + str(uuid.UUID(bytes_le=bytes(e[:16])))[:8],
                    "fs": detect_fs(img, first * SECTOR)})
    return out
