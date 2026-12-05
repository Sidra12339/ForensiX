"""Desktop window (Tkinter, included with Python on Windows)."""
import os
import queue
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

from .case import Case

NAVY = "#0b3c6d"


def hex_dump(data, base=0):
    lines = []
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{base + i:010X}  {row.hex(' ').upper():<47}  {text}")
    return "\n".join(lines)


class App(tk.Tk):
    def __init__(self, output="case_output"):
        super().__init__()
        self.title("ForensiX - Digital Forensics Tool")
        self.geometry("1100x680")
        self.case = Case(output, "Investigation", "Examiner")
        self.files, self.jobs, self.busy = [], queue.Queue(), False
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview.Heading", background=NAVY, foreground="white")
        tk.Label(self, text="ForensiX   |   read-only forensic analysis", bg=NAVY, fg="white",
                 font=("Times New Roman", 16, "bold"), anchor="w", padx=12, pady=8).pack(fill="x")
        bar = ttk.Frame(self, padding=6)
        bar.pack(fill="x")
        for text, cmd in [("1. Open image", self.open_image), ("Acquire image", self.acquire),
                          ("2. List files", self.list_files), ("3. Recover", self.recover),
                          ("4. Carve", self.carve), ("USB log", self.usb),
                          ("Verify hash", self.verify), ("5. Report", self.report)]:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=2)
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=6)
        self.trees = {}
        for name, cols in [("Evidence", ("Item", "Value")),
                           ("Files", ("Path", "Bytes", "Deleted", "Modified")),
                           ("Recovered", ("Original path", "Bytes", "Saved as", "SHA-256", "Note")),
                           ("Carved", ("Offset", "Type", "Bytes", "Method", "Status", "Saved as")),
                           ("USB history", ("Time", "Event", "Vendor", "Product", "Serial", "Operation", "Meaning"))]:
            frame = ttk.Frame(self.tabs)
            tree = ttk.Treeview(frame, columns=cols, show="headings")
            for c in cols:
                tree.heading(c, text=c)
                tree.column(c, width=260 if c in ("Path", "Value", "Note", "SHA-256", "Method", "Meaning") else 120, anchor="w")
            scroll = ttk.Scrollbar(frame, command=tree.yview)
            tree.configure(yscrollcommand=scroll.set)
            tree.tag_configure("deleted", foreground="#b00020")
            scroll.pack(side="right", fill="y")
            tree.pack(fill="both", expand=True)
            self.tabs.add(frame, text=name)
            self.trees[name] = tree
        self.hex = tk.Text(self, height=11, font=("Courier New", 10), bg="#181c24", fg="#dee2e8")
        self.hex.pack(fill="x", padx=6, pady=4)
        self.status = tk.StringVar(value="Open a disk image to begin.")
        ttk.Label(self, textvariable=self.status, padding=4).pack(fill="x")
        self.trees["Files"].bind("<<TreeviewSelect>>", self.preview)
        self.after(100, self.poll)

    # work runs in a second thread so the window stays responsive
    def work(self, label, job, done):
        if self.busy:
            return
        self.busy = True
        self.status.set(label + " ...")

        def run():
            try:
                self.jobs.put((done, job(), None))
            except Exception as error:
                self.jobs.put((done, None, error))
        threading.Thread(target=run, daemon=True).start()

    def poll(self):
        try:
            done, result, error = self.jobs.get_nowait()
            self.busy = False
            if error:
                self.status.set("Error")
                messagebox.showerror("ForensiX", str(error))
            else:
                done(result)
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def fill(self, name, rows, tags=None):
        tree = self.trees[name]
        tree.delete(*tree.get_children())
        for i, r in enumerate(rows):
            tree.insert("", "end", iid=str(i), values=list(r), tags=(tags[i],) if tags else ())
        self.tabs.select(tree.master)

    def need_image(self):
        if self.case.img is None:
            messagebox.showinfo("ForensiX", "Open a disk image first.")
        return self.case.img is not None

    def open_image(self, path=None):
        path = path or filedialog.askopenfilename(title="Disk image")
        if path and not self.busy:
            self.work("Hashing and reading the image", lambda: self.case.open(path), self.opened)

    def opened(self, volumes):
        for name in self.trees:
            self.fill(name, [])
        self.files = []
        h = self.case.hashes
        rows = [("Image", self.case.path), ("Bytes", h["size"]), ("MD5", h["md5"]), ("SHA-256", h["sha256"])]
        rows += [(f"Volume {v['index']}", f"{v['fs'] or v['type']} at byte {v['start']}, {v['sectors']} sectors") for v in volumes]
        self.fill("Evidence", rows)
        self.hex.delete("1.0", "end")
        self.hex.insert("1.0", hex_dump(self.case.img[:512]))
        self.status.set("Image opened read-only. The first sector is shown below.")

    def acquire(self):
        source = filedialog.askopenfilename(title="Source file (or type \\\\.\\F: for a volume)")
        destination = source and filedialog.asksaveasfilename(title="Save image as", defaultextension=".img")
        if source and destination:
            self.work("Acquiring", lambda: self.case.acquire(source, destination),
                      lambda r: self.status.set(f"Image verified: {r['verified']}  SHA-256 {r['sha256']}"))

    def list_files(self):
        if self.need_image():
            self.work("Reading the file system", self.case.list_files, self.listed)

    def listed(self, files):
        self.files = files
        self.fill("Files", [(f["path"], f["size"], "yes" if f["deleted"] else "no", f["modified"]) for _, f in files],
                  ["deleted" if f["deleted"] else "" for _, f in files])
        self.status.set(f"{len(files)} files; deleted files are red. Select one to see its content.")

    def preview(self, _event=None):
        selected = self.trees["Files"].selection()
        if selected and not self.busy:
            fs, f = self.files[int(selected[0])]
            data, note = fs.read(f)
            self.hex.delete("1.0", "end")
            self.hex.insert("1.0", hex_dump(data[:1024]) if data else note)
            self.status.set(f"{f['path']}: {note}")

    def recover(self):
        if not self.need_image():
            return
        chosen = [self.files[int(i)] for i in self.trees["Files"].selection()] or None

        def done(_rows):
            self.fill("Recovered", self.case.sections["Recovered files"][2])
            self.status.set(f"Saved in {os.path.abspath(self.case.output)}")
        self.work("Recovering", lambda: self.case.recover(chosen), done)

    def carve(self):
        if self.need_image():
            self.work("Carving (this can take some minutes)", self.case.carve,
                      lambda rows: (self.fill("Carved", [r[:6] for r in rows]),
                                    self.status.set(f"{len(rows)} items carved")))

    def usb(self, path=None):
        path = path or filedialog.askopenfilename(title="Exported event log",
                                                  filetypes=[("Event log export", "*.xml *.csv")])
        if path:
            self.work("Reading the event log", lambda: self.case.usb_log(path),
                      lambda rows: (self.fill("USB history", rows),
                                    self.status.set(f"{len(rows)} connection/removal records")))

    def verify(self):
        if self.need_image():
            self.work("Hashing again", self.case.verify,
                      lambda same: self.status.set("Evidence unchanged: SHA-256 matches." if same
                                                   else "WARNING: the evidence changed!"))

    def report(self):
        path = os.path.abspath(self.case.report())
        self.status.set(f"Report saved: {path}")
        webbrowser.open("file://" + path)


def run():
    App().mainloop()
