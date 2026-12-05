"""NTFS: read the Master File Table, list deleted files and recover them."""
import datetime
import struct

STD_INFO, FILE_NAME, DATA, END = 0x10, 0x30, 0x80, 0xFFFFFFFF


def _filetime(v):
    if not v:
        return ""
    try:
        t = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=v // 10)
    except OverflowError:
        return ""
    return t.strftime("%Y-%m-%d %H:%M:%S")


def data_runs(raw):
    """Decode a run list into [(start cluster or None for sparse, length)]."""
    runs, pos, cluster = [], 0, 0
    while pos < len(raw) and raw[pos]:
        n_len, n_off = raw[pos] & 0x0F, raw[pos] >> 4
        pos += 1
        length = int.from_bytes(raw[pos:pos + n_len], "little")
        pos += n_len
        if n_off:
            cluster += int.from_bytes(raw[pos:pos + n_off], "little", signed=True)
            runs.append((cluster, length))
        else:
            runs.append((None, length))
        pos += n_off
    return runs


class Ntfs:
    def __init__(self, img, start=0):
        self.img, self.start = img, start
        b = img[start:start + 512]
        self.bps, spc = struct.unpack_from("<HB", b, 11)
        self.spc = spc if spc < 128 else 1 << (256 - spc)
        self.cluster_size = self.bps * self.spc
        mft, = struct.unpack_from("<Q", b, 48)
        rec = struct.unpack_from("<b", b, 64)[0]
        self.record_size = rec * self.cluster_size if rec > 0 else 1 << -rec
        if not self.cluster_size or self.record_size < 512:
            raise ValueError("not a valid NTFS boot sector")
        self.mft_at = start + mft * self.cluster_size
        first = self._record_at(self.mft_at)
        if not first:
            raise ValueError("the first MFT record is damaged")
        data = next(a for a in self._attributes(first) if a["type"] == DATA and not a["name"])
        self.mft_runs, self.mft_size = data["runs"], data["size"]
        self.info = {"File system": "NTFS", "Bytes per sector": self.bps,
                     "Sectors per cluster": self.spc, "MFT start cluster": mft,
                     "MFT record size": self.record_size,
                     "MFT records": self.mft_size // self.record_size}

    def _record_at(self, at):
        """Read one MFT record and apply the update sequence (fixup) array."""
        r = bytearray(self.img[at:at + self.record_size])
        if r[:4] != b"FILE" or len(r) < self.record_size:
            return None
        off, count = struct.unpack_from("<HH", r, 4)
        for i in range(1, count):
            end = i * 512 - 2
            if end + 2 > len(r) or r[end:end + 2] != r[off:off + 2]:
                return None
            r[end:end + 2] = r[off + 2 * i:off + 2 * i + 2]
        return bytes(r)

    def _attributes(self, r):
        pos, = struct.unpack_from("<H", r, 20)
        while pos + 24 <= len(r):
            atype, length = struct.unpack_from("<II", r, pos)
            if atype == END or length < 24 or pos + length > len(r):
                break
            non_resident, name_len, name_off, flags = struct.unpack_from("<BBHH", r, pos + 8)
            a = {"type": atype, "flags": flags, "resident": not non_resident,
                 "name": r[pos + name_off:pos + name_off + 2 * name_len].decode("utf-16-le", "replace")}
            if non_resident:
                run_off, = struct.unpack_from("<H", r, pos + 32)
                a["size"], = struct.unpack_from("<Q", r, pos + 48)
                a["runs"] = data_runs(r[pos + run_off:pos + length])
            else:
                size, off = struct.unpack_from("<IH", r, pos + 16)
                a["size"] = size
                a["content"] = r[pos + off:pos + off + size]
            yield a
            pos += length

    def record(self, number):
        offset = number * self.record_size
        for cluster, length in self.mft_runs:
            span = length * self.cluster_size
            if offset < span:
                if cluster is None:
                    return None
                return self._record_at(self.start + cluster * self.cluster_size + offset)
            offset -= span
        return None

    def files(self):
        entries, names = [], {}
        for number in range(self.mft_size // self.record_size):
            r = self.record(number)
            if not r:
                continue
            flags, = struct.unpack_from("<H", r, 22)
            base, = struct.unpack_from("<Q", r, 32)
            if base:
                continue                      # extension record
            name, parent, space, data, created, modified = None, 5, -1, None, "", ""
            for a in self._attributes(r):
                if a["type"] == STD_INFO and a["resident"] and a["size"] >= 16:
                    c, m = struct.unpack_from("<QQ", a["content"])
                    created, modified = _filetime(c), _filetime(m)
                elif a["type"] == FILE_NAME and a["resident"] and a["size"] >= 66:
                    c = a["content"]
                    ns = c[65]
                    rank = {1: 3, 3: 3, 0: 2, 2: 1}.get(ns, 0)
                    if rank > space:
                        space = rank
                        name = c[66:66 + 2 * c[64]].decode("utf-16-le", "replace")
                        parent = struct.unpack_from("<Q", c)[0] & 0xFFFFFFFFFFFF
                elif a["type"] == DATA and not a["name"]:
                    data = a
            if name is None:
                continue
            is_dir = bool(flags & 2)
            names[number] = (name, parent)
            if is_dir or number < 24:
                continue
            entries.append({"record": number, "name": name, "parent": parent,
                            "deleted": not flags & 1, "created": created,
                            "modified": modified, "data": data,
                            "size": data["size"] if data else 0,
                            "resident": bool(data and data["resident"])})
        for e in entries:
            parts, p, seen = [e["name"]], e["parent"], set()
            while p != 5 and p in names and p not in seen:
                seen.add(p)
                parts.insert(0, names[p][0])
                p = names[p][1]
            e["path"] = "/".join(parts)
        # $Extend holds internal NTFS metadata, not user files
        return [e for e in entries if not e["path"].startswith("$Extend/")]

    def _bitmap(self):
        r = self.record(6)                    # $Bitmap
        if not r:
            return None
        for a in self._attributes(r):
            if a["type"] == DATA and not a["name"]:
                return a["content"] if a["resident"] else self._read_runs(a["runs"], a["size"])
        return None

    def _read_runs(self, runs, size):
        out = bytearray()
        for cluster, length in runs:
            n = min(length * self.cluster_size, size - len(out))
            if cluster is None:
                out += bytes(n)
            else:
                at = self.start + cluster * self.cluster_size
                out += self.img[at:at + n]
            if len(out) >= size:
                break
        return bytes(out)

    def read(self, f):
        a = f["data"]
        if a is None:
            return None, "no data attribute in this record"
        if a["flags"] & 0x4001:
            return None, "compressed or encrypted data is not supported"
        if a["resident"]:
            return a["content"], "resident: content stored inside the MFT record"
        data = self._read_runs(a["runs"], a["size"])
        if len(data) != a["size"]:
            return None, "run list is incomplete or points outside the image"
        note = f"non-resident: {len(a['runs'])} data run(s)"
        bitmap = self._bitmap() if f["deleted"] else None
        if bitmap:
            used = sum(1 for c, n in a["runs"] if c is not None for k in range(c, c + n)
                       if k // 8 < len(bitmap) and bitmap[k // 8] >> (k % 8) & 1)
            if used:
                note += f"; WARNING: {used} cluster(s) are in use again, probably overwritten"
        return data, note
