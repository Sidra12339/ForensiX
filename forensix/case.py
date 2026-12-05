"""One investigation: runs the modules, records results and the audit log.
The command line and the window both use this class."""
import os

from . import carving, core, partitions, report, usblog
from .fat32 import Fat32
from .ntfs import Ntfs


class Case:
    def __init__(self, output="case_output", name="Case 1", examiner="Examiner"):
        self.output, self.name, self.examiner = output, name, examiner
        os.makedirs(output, exist_ok=True)
        self.audit = core.AuditLog(os.path.join(output, "audit.log"))
        self.sections = {}
        self.path = self.img = None
        self.hashes = None

    def add(self, title, headers, rows):
        self.sections[title] = (title, headers, rows)

    def hash(self, path):
        md5, sha, size = core.hash_file(path)
        self.audit.add(f"hash {os.path.basename(path)}: sha256={sha}")
        return {"md5": md5, "sha256": sha, "size": size}

    def acquire(self, source, destination):
        r = core.acquire(source, destination)
        self.audit.add(f"acquired {source} -> {destination}, verified={r['verified']}, sha256={r['sha256']}")
        self.add("Acquisition", ["Source", "Image", "Bytes", "MD5", "SHA-256", "Verified"],
                 [[source, destination, r["size"], r["md5"], r["sha256"], r["verified"]]])
        return r

    def open(self, path):
        if self.img is not None:
            self.img.close()
        self.img, self.path = core.open_image(path), path
        self.sections.clear()
        self.hashes = self.hash(path)
        h = self.hashes
        self.add("Evidence", ["File", "Bytes", "MD5", "SHA-256"],
                 [[os.path.basename(path), h["size"], h["md5"], h["sha256"]]])
        self.audit.add(f"opened {path} read-only")
        vols = partitions.find_volumes(self.img)
        self.add("Volumes", ["No.", "Start byte", "Sectors", "Type", "File system"],
                 [[v["index"], v["start"], v["sectors"], v["type"], v["fs"] or "-"] for v in vols])
        return vols

    def file_system(self, volume):
        cls = {"FAT32": Fat32, "NTFS": Ntfs}.get(volume["fs"])
        if not cls:
            raise ValueError("only FAT32 and NTFS volumes are supported")
        return cls(self.img, volume["start"])

    def list_files(self):
        """All files of all supported volumes: [(file system, record)]."""
        out = []
        for v in partitions.find_volumes(self.img):
            if v["fs"]:
                fs = self.file_system(v)
                self.add(f"Volume {v['index']} layout", ["Item", "Value"], list(fs.info.items()))
                out += [(fs, f) for f in fs.files()]
        self.add("Files", ["Path", "Bytes", "Deleted", "Modified"],
                 [[f["path"], f["size"], "yes" if f["deleted"] else "no", f["modified"]] for _, f in out])
        self.audit.add(f"listed {len(out)} files, {sum(f['deleted'] for _, f in out)} deleted")
        return out

    def recover(self, items=None):
        """Recover the given (fs, record) pairs, or every deleted file."""
        if items is None:
            items = [(fs, f) for fs, f in self.list_files() if f["deleted"]]
        folder = os.path.join(self.output, "recovered")
        rows = []
        for fs, f in items:
            data, note = fs.read(f)
            if data is None:
                rows.append([f["path"], f["size"], "not recovered", "", note])
                continue
            path, sha = core.save(folder, f["name"], data)
            rows.append([f["path"], len(data), os.path.relpath(path, self.output), sha, note])
        old = self.sections.get("Recovered files", ("", [], []))[2]
        self.add("Recovered files", ["Original path", "Bytes", "Saved as", "SHA-256", "Note"], old + rows)
        self.audit.add(f"recovery attempted for {len(rows)} file(s)")
        return rows

    def carve(self, kinds=("jpg", "png", "pdf", "zip"), gap=True, progress=None):
        folder = os.path.join(self.output, "carved")
        rows = []
        for r in carving.carve(self.img, kinds, gap_carving=gap, progress=progress):
            path, sha = core.save(folder, f"{r['offset']:010d}.{r['type']}", r["data"])
            rows.append([r["offset"], r["type"], r["size"], r["method"], r["status"],
                         os.path.relpath(path, self.output), sha])
        self.add("Carved files", ["Offset", "Type", "Bytes", "Method", "Status", "Saved as", "SHA-256"], rows)
        self.audit.add(f"carving finished: {len(rows)} item(s)")
        return rows

    def usb_log(self, path):
        events = usblog.parse(path)
        h = self.hash(path)
        self.add("USB log file", ["File", "SHA-256"], [[os.path.basename(path), h["sha256"]]])
        rows = [[e["time"], e["id"], e["vendor"], e["product"], e["serial"], e["operation"], e["meaning"]]
                for e in usblog.key_events(events)]
        self.add("USB connections and removals",
                 ["Time", "Event", "Vendor", "Product", "Serial", "Operation", "Meaning"], rows)
        self.audit.add(f"USB log: {len(events)} USB events, {len(rows)} connection/removal records")
        return rows

    def verify(self):
        """Hash the evidence again to show that it did not change."""
        same = self.hash(self.path)["sha256"] == self.hashes["sha256"]
        self.audit.add(f"evidence integrity check: {'unchanged' if same else 'CHANGED'}")
        return same

    def report(self):
        path = os.path.join(self.output, "report.html")
        report.write(path, self.name, self.examiner, list(self.sections.values()), self.audit)
        return path
