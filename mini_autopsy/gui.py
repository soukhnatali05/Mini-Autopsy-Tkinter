"""Desktop app (Tkinter) front-end for mini-autopsy.

Pick an image and the modules to run, press Run, watch the live progress /
log, and the HTML report opens automatically when the analysis finishes.
The heavy work runs on a background thread so the window stays responsive;
updates are marshalled back to the UI thread through a queue.
"""
import os
import queue
import threading
import webbrowser
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from . import __version__
from .image import Image
from .custody import Custody
from .report import render
from . import modules as mods

KNOWN_MD5 = "aee4fcd9301c03b3b054623ca261959a"  # NIST SCHARDT acquisition hash

MODULE_LABELS = [
    ("registry", "Registry  (OS, accounts, software, NICs, USB)"),
    ("identity", "Identity  (Look@LAN irunin.ini — Greg = Mr Evil)"),
    ("recycle", "Recycle Bin  (INFO2 deleted executables)"),
    ("deleted", "Deleted files  (filesystem-reported count)"),
    ("carve", "Carve images  (JPEG/PNG — slower)"),
]


class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        root.title("mini-autopsy  v%s" % __version__)
        root.geometry("680x560")
        root.minsize(620, 520)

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
        tk.Label(header, text="triage tool  ·  NIST Hacking Case", bg="#1f4e79",
                 fg="#cdd9e5", font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=(0, 10))

        # --- image + output pickers ---
        form = ttk.Frame(root)
        form.pack(fill="x", **pad)
        ttk.Label(form, text="Image (first split part):").grid(row=0, column=0, sticky="w")
        self.image_var = tk.StringVar(value=r"C:\Forensics\NIST\Working\SCHARDT.001")
        ttk.Entry(form, textvariable=self.image_var, width=58).grid(row=0, column=1, sticky="we", padx=6)
        ttk.Button(form, text="Browse…", command=self.pick_image).grid(row=0, column=2)
        ttk.Label(form, text="Output folder:").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.out_var = tk.StringVar(value=os.path.join(os.getcwd(), "report"))
        ttk.Entry(form, textvariable=self.out_var, width=58).grid(row=1, column=1, sticky="we", padx=6, pady=(6, 0))
        ttk.Button(form, text="Browse…", command=self.pick_out).grid(row=1, column=2, pady=(6, 0))
        form.columnconfigure(1, weight=1)

        # --- modules ---
        box = ttk.LabelFrame(root, text="Modules to run")
        box.pack(fill="x", **pad)
        self.mod_vars = {}
        for i, (name, label) in enumerate(MODULE_LABELS):
            var = tk.BooleanVar(value=(name in mods.DEFAULT))
            self.mod_vars[name] = var
            ttk.Checkbutton(box, text=label, variable=var).grid(row=i, column=0, sticky="w", padx=10, pady=2)
        self.hash_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(box, text="Hash image for chain of custody (MD5 + SHA-256)",
                        variable=self.hash_var).grid(row=len(MODULE_LABELS), column=0, sticky="w", padx=10, pady=(8, 4))

        # --- run row ---
        run = ttk.Frame(root)
        run.pack(fill="x", **pad)
        self.run_btn = ttk.Button(run, text="▶  Run analysis", command=self.start)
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

    # ---- pickers ----
    def pick_image(self):
        p = filedialog.askopenfilename(title="Select the image (e.g. SCHARDT.001)")
        if p:
            self.image_var.set(p)

    def pick_out(self):
        p = filedialog.askdirectory(title="Select output folder")
        if p:
            self.out_var.set(p)

    # ---- logging helpers (UI thread) ----
    def _log(self, text):
        self.log.insert("end", text + "\n")
        self.log.see("end")

    # ---- run ----
    def start(self):
        selected = [n for n, v in self.mod_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning("mini-autopsy", "Pick at least one module.")
            return
        if not os.path.exists(self.image_var.get()):
            messagebox.showerror("mini-autopsy", "Image not found:\n" + self.image_var.get())
            return
        self.run_btn.config(state="disabled")
        self.open_btn.config(state="disabled")
        self.log.delete("1.0", "end")
        self.progress.config(value=0)
        opts = {"image": self.image_var.get(), "out": self.out_var.get(),
                "modules": selected, "hash": self.hash_var.get()}
        threading.Thread(target=self.worker, args=(opts,), daemon=True).start()

    def worker(self, opts):
        q = self.q
        try:
            os.makedirs(opts["out"], exist_ok=True)
            q.put(("status", "Opening image…"))
            image = Image(opts["image"])
            q.put(("log", "[*] %d partition(s); NTFS at offset %d; %.2f GB"
                   % (len(image.partitions), image.fs_offset, image.size / 1e9)))
            custody = Custody(os.path.join(opts["out"], "chain_of_custody.json"))
            custody.log("open-image", "+".join(os.path.basename(p) for p in image.parts),
                        size_bytes=image.size)

            img_hash = {}
            if opts["hash"]:
                q.put(("status", "Hashing image (chain of custody)…"))

                def prog(done, total):
                    q.put(("progress", 100.0 * done / total if total else 0))

                img_hash = custody.hash_image(image, progress=prog)
                q.put(("progress", 100.0))
                q.put(("log", "[+] MD5    = " + img_hash["md5"]))
                q.put(("log", "[+] SHA256 = " + img_hash["sha256"]))
                if img_hash["md5"] == KNOWN_MD5:
                    q.put(("log", "    \u2713 matches the acquisition hash"))

            results = []
            for name in opts["modules"]:
                q.put(("status", "Running module: " + name))
                q.put(("log", "[*] module: " + name))
                res = mods.ALL[name].run(image, custody, opts["out"])
                results.append(res)
                for f in res["findings"][:3]:
                    q.put(("log", "      - %s: %s" % (f["label"], f["value"])))

            html, js = render(opts["out"], "NIST Hacking Case", image, img_hash, results,
                              custody, opts["modules"])
            custody.save()
            q.put(("log", "[+] report : " + html))
            q.put(("done", html, self._summary(results, img_hash)))
        except Exception as e:
            q.put(("error", str(e)))

    @staticmethod
    def _summary(results, img_hash):
        bits = []
        stats = {k: v for r in results for k, v in r.get("stats", {}).items()}
        if "deleted_files" in stats:
            bits.append("%d deleted" % stats["deleted_files"])
        if "recycled_executables" in stats:
            bits.append("%d recycled exes" % stats["recycled_executables"])
        if "accounts" in stats:
            bits.append("%d accounts" % stats["accounts"])
        if img_hash.get("md5") == KNOWN_MD5:
            bits.append("MD5 \u2713")
        return "  ·  ".join(bits) if bits else "analysis complete"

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
                    self.status.set("\u2713 Done  ·  " + rest[1])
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
