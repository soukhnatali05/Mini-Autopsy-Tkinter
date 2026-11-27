"""Desktop app (Tkinter) front-end for mini-autopsy.

Pick a data source and the modules to run, press Run, watch the live
progress / log, and the HTML report opens automatically when the analysis
finishes. The heavy work runs on a background thread so the window stays
responsive; updates are marshalled back to the UI thread through a queue.
"""
import os
import queue
import threading
import webbrowser
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from . import __version__
from .core import run_analysis
from . import modules as mods

# Autopsy-style data source types -> internal source_kind
SOURCE_TYPES = [
    ("Disk Image or VM File", "disk"),
    ("Logical Files (folder)", "logical"),
    ("Unallocated Space Image File", "unalloc"),
]

MODULE_LABELS = [
    ("registry", "Registry  (OS, accounts, software, NICs, USB)"),
    ("identity", "Identity  (Look@LAN irunin.ini - Greg = Mr Evil)"),
    ("recycle", "Recycle Bin  (INFO2 deleted executables)"),
    ("deleted", "Deleted files  (filesystem-reported count)"),
    ("carve", "Carve images  (JPEG/PNG gallery - slower)"),
]


class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        root.title("mini-autopsy  v%s" % __version__)
        root.geometry("680x580")
        root.minsize(620, 540)

        pad = {"padx": 12, "pady": 6}
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass

        header = tk.Frame(root, bg="#1f4e79")
        header.pack(fill="x")
        tk.Label(header, text="mini-autopsy", bg="#1f4e79", fg="white",
                 font=("Segoe UI Semibold", 16)).pack(anchor="w", padx=14, pady=(10, 0))
        tk.Label(header, text="triage tool  -  NIST Hacking Case", bg="#1f4e79",
                 fg="#cdd9e5", font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=(0, 10))

        # --- data-source type + pickers ---
        form = ttk.Frame(root)
        form.pack(fill="x", **pad)
        ttk.Label(form, text="Data source type:").grid(row=0, column=0, sticky="w")
        self.src_var = tk.StringVar(value=SOURCE_TYPES[0][0])
        src_combo = ttk.Combobox(form, textvariable=self.src_var, state="readonly",
                                 values=[s[0] for s in SOURCE_TYPES], width=40)
        src_combo.grid(row=0, column=1, sticky="w", padx=6)
        src_combo.bind("<<ComboboxSelected>>", self.on_source_change)

        self.src_label = ttk.Label(form, text="Image (first split part):")
        self.src_label.grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.image_var = tk.StringVar(value=r"C:\Forensics\NIST\Working\SCHARDT.001")
        ttk.Entry(form, textvariable=self.image_var, width=58).grid(row=1, column=1, sticky="we", padx=6, pady=(6, 0))
        ttk.Button(form, text="Browse...", command=self.pick_image).grid(row=1, column=2, pady=(6, 0))

        ttk.Label(form, text="Output folder:").grid(row=2, column=0, sticky="w", pady=(6, 0))
        self.out_var = tk.StringVar(value=os.path.join(os.getcwd(), "report"))
        ttk.Entry(form, textvariable=self.out_var, width=58).grid(row=2, column=1, sticky="we", padx=6, pady=(6, 0))
        ttk.Button(form, text="Browse...", command=self.pick_out).grid(row=2, column=2, pady=(6, 0))
        form.columnconfigure(1, weight=1)

        # --- modules ---
        box = ttk.LabelFrame(root, text="Modules to run (for a disk image)")
        box.pack(fill="x", **pad)
        self.mod_vars = {}
        self.mod_btns = {}
        for i, (name, label) in enumerate(MODULE_LABELS):
            var = tk.BooleanVar(value=(name in mods.DEFAULT))
            self.mod_vars[name] = var
            btn = ttk.Checkbutton(box, text=label, variable=var)
            btn.grid(row=i, column=0, sticky="w", padx=10, pady=2)
            self.mod_btns[name] = btn
        self.hash_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(box, text="Hash source for chain of custody (MD5 + SHA-256)",
                        variable=self.hash_var).grid(row=len(MODULE_LABELS), column=0, sticky="w", padx=10, pady=(8, 4))

        # --- run row ---
        run = ttk.Frame(root)
        run.pack(fill="x", **pad)
        self.run_btn = ttk.Button(run, text="Run analysis", command=self.start)
        self.run_btn.pack(side="left")
        self.open_btn = ttk.Button(run, text="Open report", command=self.open_report, state="disabled")
        self.open_btn.pack(side="left", padx=8)
        self.progress = ttk.Progressbar(run, mode="determinate", length=260)
        self.progress.pack(side="right")

        self.status = tk.StringVar(value="Ready.")
        ttk.Label(root, textvariable=self.status, foreground="#1f4e79").pack(anchor="w", padx=12)

        # --- log ---
        logf = ttk.Frame(root)
        logf.pack(fill="both", expand=True, **pad)
        self.log = tk.Text(logf, height=12, font=("Consolas", 9), bg="#0f172a", fg="#d1d5db",
                           insertbackground="#d1d5db", relief="flat", wrap="word")
        self.log.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(logf, command=self.log.yview)
        sb.pack(side="right", fill="y")
        self.log.config(yscrollcommand=sb.set)

        self.report_path = None
        self.root.after(120, self.poll)

    # ---- source type ----
    def source_kind(self):
        for label, kind in SOURCE_TYPES:
            if label == self.src_var.get():
                return kind
        return "disk"

    def on_source_change(self, _evt=None):
        kind = self.source_kind()
        self.src_label.config(text={"disk": "Image (first split part):",
                                    "logical": "Folder of files:",
                                    "unalloc": "Raw / unallocated file:"}[kind])
        for name, btn in self.mod_btns.items():
            btn.config(state=("normal" if kind == "disk" else "disabled"))

    # ---- pickers ----
    def pick_image(self):
        if self.source_kind() == "logical":
            p = filedialog.askdirectory(title="Select a folder of files")
        else:
            p = filedialog.askopenfilename(title="Select the image / raw file")
        if p:
            self.image_var.set(p)

    def pick_out(self):
        p = filedialog.askdirectory(title="Select output folder")
        if p:
            self.out_var.set(p)

    def _log(self, text):
        self.log.insert("end", text + "\n")
        self.log.see("end")

    # ---- run ----
    def start(self):
        kind = self.source_kind()
        selected = [n for n, v in self.mod_vars.items() if v.get()]
        if kind == "disk" and not selected:
            messagebox.showwarning("mini-autopsy", "Pick at least one module.")
            return
        if not os.path.exists(self.image_var.get()):
            messagebox.showerror("mini-autopsy", "Path not found:\n" + self.image_var.get())
            return
        self.run_btn.config(state="disabled")
        self.open_btn.config(state="disabled")
        self.log.delete("1.0", "end")
        self.progress.config(value=0)
        opts = {"source_kind": kind, "image": self.image_var.get(), "out": self.out_var.get(),
                "modules": selected, "hash": self.hash_var.get(), "case": "NIST Hacking Case"}
        threading.Thread(target=self.worker, args=(opts,), daemon=True).start()

    def worker(self, opts):
        q = self.q

        def log(s):
            q.put(("log", s))

        def prog(done, total):
            q.put(("progress", 100.0 * done / total if total else 0))

        try:
            q.put(("status", "Analyzing..."))
            html, js, summary = run_analysis(opts, progress=prog, log=log)
            q.put(("progress", 100.0))
            q.put(("log", "[+] report : " + html))
            q.put(("done", html, summary))
        except Exception as e:
            q.put(("error", str(e)))

    # ---- queue poll (UI thread) ----
    def poll(self):
        try:
            while True:
                kind, *rest = self.q.get_nowait()
                if kind == "log":
                    self._log(rest[0])
                elif kind == "status":
                    self.status.set(rest[0])
                elif kind == "progress":
                    self.progress.config(value=rest[0])
                elif kind == "done":
                    self.report_path = rest[0]
                    self.status.set("Done  -  " + rest[1])
                    self.run_btn.config(state="normal")
                    self.open_btn.config(state="normal")
                    self.open_report()
                elif kind == "error":
                    self.status.set("Error.")
                    self.run_btn.config(state="normal")
                    messagebox.showerror("mini-autopsy", rest[0])
        except queue.Empty:
            pass
        self.root.after(120, self.poll)

    def open_report(self):
        if self.report_path and os.path.exists(self.report_path):
            webbrowser.open("file:///" + self.report_path.replace("\\", "/"))


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
