"""FAT32: list files (including deleted ones) and recover them."""
import struct

DELETED, ATTR_LFN, ATTR_DIR, ATTR_LABEL = 0xE5, 0x0F, 0x10, 0x08


def _dos_time(date, time):
    if not date:
        return ""
    return (f"{1980 + (date >> 9)}-{(date >> 5) & 15:02d}-{date & 31:02d} "
            f"{time >> 11:02d}:{(time >> 5) & 63:02d}:{(time & 31) * 2:02d}")


class Fat32:
    def __init__(self, img, start=0):
        self.img, self.start = img, start
        b = img[start:start + 512]
        self.bps, self.spc, reserved, fats = struct.unpack_from("<HBHB", b, 11)
        spf, = struct.unpack_from("<I", b, 36)
        self.root, = struct.unpack_from("<I", b, 44)
        total, = struct.unpack_from("<I", b, 32)
        if self.bps not in (512, 1024, 2048, 4096) or not self.spc or not spf:
            raise ValueError("not a valid FAT32 boot sector")
        self.fat_at = start + reserved * self.bps
        self.data_at = self.fat_at + fats * spf * self.bps
        self.cluster_size = self.bps * self.spc
        self.clusters = (total - reserved - fats * spf) // self.spc
        self.info = {"File system": "FAT32", "Bytes per sector": self.bps,
                     "Sectors per cluster": self.spc, "Reserved sectors": reserved,
                     "FAT copies": fats, "Sectors per FAT": spf,
                     "Root directory cluster": self.root, "Clusters": self.clusters}

    def fat(self, n):
        return struct.unpack_from("<I", self.img, self.fat_at + 4 * n)[0] & 0x0FFFFFFF

    def cluster(self, n):
        at = self.data_at + (n - 2) * self.cluster_size
        return self.img[at:at + self.cluster_size]

    def valid(self, n):
        return 2 <= n < self.clusters + 2

    def chain(self, n):
        seen = []
        while self.valid(n) and n not in seen:
            seen.append(n)
            n = self.fat(n)
        return seen

    def files(self):
        """Walk the directory tree. Returns a list of file records."""
        out, queue, visited = [], [(self.root, "", False)], set()
        while queue:
            first, path, parent_deleted = queue.pop(0)
            if first in visited:
                continue
            visited.add(first)
            clusters = [first] if parent_deleted else self.chain(first)
            raw = b"".join(self.cluster(c) for c in clusters)
            lfn = []
            for pos in range(0, len(raw) - 31, 32):
                e = raw[pos:pos + 32]
                if e[0] == 0:
                    break
                if e[11] == ATTR_LFN:
                    part = e[1:11] + e[14:26] + e[28:32]
                    lfn.insert(0, part.decode("utf-16-le", "replace"))
                    continue
                long_name = "".join(lfn).split("\x00")[0]
                lfn = []
                if e[11] & ATTR_LABEL or e[:2] in (b". ", b".."):
                    continue
                deleted = e[0] == DELETED or parent_deleted
                base = e[0:8].decode("latin-1").rstrip()
                if e[0] == DELETED:
                    base = "_" + base[1:]
                ext = e[8:11].decode("latin-1").rstrip()
                name = long_name or (base + ("." + ext if ext else ""))
                hi, = struct.unpack_from("<H", e, 20)
                wtime, wdate, lo, size = struct.unpack_from("<HHHI", e, 22)
                start = (hi << 16) | lo
                if e[11] & ATTR_DIR:
                    if self.valid(start):
                        queue.append((start, path + name + "/", deleted))
                    continue
                out.append({"name": name, "path": path + name, "size": size,
                            "deleted": deleted, "cluster": start,
                            "modified": _dos_time(wdate, wtime)})
        return out

    def read(self, f):
        """Return (data, note). For a deleted file the FAT chain is gone, so the
        clusters are assumed to follow each other and must still be free."""
        size, start = f["size"], f["cluster"]
        if size == 0:
            return b"", "empty file"
        if not self.valid(start):
            return None, "start cluster is not valid"
        need = (size + self.cluster_size - 1) // self.cluster_size
        if not f["deleted"]:
            data = b"".join(self.cluster(c) for c in self.chain(start))
            return data[:size], "followed the FAT chain"
        run = range(start, start + need)
        if not self.valid(run[-1]):
            return None, "file would pass the end of the volume"
        used = sum(1 for c in run if self.fat(c))
        data = b"".join(self.cluster(c) for c in run)[:size]
        if used:
            return data, f"WARNING: {used} of {need} clusters are in use again; probably overwritten"
        return data, "assumed contiguous; all clusters are free"
