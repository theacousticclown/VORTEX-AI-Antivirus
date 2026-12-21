import json
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
DEFAULT_WATCH = Path.home() / "Downloads"
REPO = "theacousticclown/VORTEX-AI-Antivirus"

class VortexDesktop:
    def __init__(self, root):
        self.root = root
        self.root.title("VORTEX | Security Control Centre")
        self.root.geometry("980x700")
        self.root.minsize(820, 580)
        self.root.configure(bg="#080d18")
        self.process = None
        self.events = queue.Queue()
        self.watch_path = tk.StringVar(value=str(DEFAULT_WATCH))
        self.auto_quarantine = tk.BooleanVar(value=False)
        self.threshold = tk.IntVar(value=90)
        self.status = tk.StringVar(value="PROTECTION OFFLINE")
        self._style()
        self._layout()
        self.root.after(250, self._poll_events)
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TButton", background="#17243a", foreground="#e8f1ff", padding=9, borderwidth=0)
        style.map("TButton", background=[("active", "#243b5b")])
        style.configure("TCheckbutton", background="#0d1728", foreground="#dce8f8")
        style.configure("Horizontal.TScale", background="#0d1728", troughcolor="#26364e")

    def _label(self, parent, value, size=11, color="#dce8f8", weight="normal"):
        return tk.Label(parent, text=value, bg=parent["bg"], fg=color, font=("Segoe UI", size, weight))

    def _layout(self):
        header = tk.Frame(self.root, bg="#080d18")
        header.pack(fill="x", padx=28, pady=(24, 14))
        self._label(header, "VORTEX", 27, "#55e6c1", "bold").pack(anchor="w")
        self._label(header, "AI-POWERED ENDPOINT SECURITY  /  DETECT. DEFEND. DOMINATE.", 9, "#7890ad").pack(anchor="w", pady=(2, 0))
        body = tk.Frame(self.root, bg="#080d18")
        body.pack(fill="both", expand=True, padx=28, pady=8)
        panel = tk.Frame(body, bg="#0d1728", highlightbackground="#1b304a", highlightthickness=1)
        panel.pack(fill="x", pady=(0, 14))
        self._label(panel, "PROTECTION CONTROL", 13, "#55e6c1", "bold").pack(anchor="w", padx=18, pady=(16, 6))
        self._label(panel, "Choose the directory monitored by the local Windows agent.", 10, "#91a5bf").pack(anchor="w", padx=18)
        row = tk.Frame(panel, bg="#0d1728")
        row.pack(fill="x", padx=18, pady=12)
        tk.Entry(row, textvariable=self.watch_path, bg="#08111f", fg="#e8f1ff", insertbackground="white", relief="flat").pack(side="left", fill="x", expand=True, ipady=9)
        ttk.Button(row, text="Browse", command=self._browse).pack(side="left", padx=(8, 0))
        controls = tk.Frame(panel, bg="#0d1728")
        controls.pack(fill="x", padx=18, pady=(0, 16))
        ttk.Button(controls, text="START PROTECTION", command=self.start).pack(side="left")
        ttk.Button(controls, text="STOP PROTECTION", command=self.stop).pack(side="left", padx=8)
        tk.Checkbutton(controls, text="Enable automatic quarantine (use with care)", variable=self.auto_quarantine, bg="#0d1728", fg="#dce8f8", selectcolor="#08111f", activebackground="#0d1728").pack(side="left", padx=12)
        self._label(panel, "Quarantine threshold (risk score)", 9, "#91a5bf").pack(anchor="w", padx=18)
        tk.Scale(panel, from_=50, to=100, orient="horizontal", variable=self.threshold, bg="#0d1728", fg="#dce8f8", troughcolor="#26364e", highlightthickness=0).pack(fill="x", padx=18, pady=(0, 8))
        status_panel = tk.Frame(body, bg="#0d1728", highlightbackground="#1b304a", highlightthickness=1)
        status_panel.pack(fill="x", pady=(0, 14))
        self._label(status_panel, "SYSTEM STATUS", 9, "#7890ad", "bold").pack(anchor="w", padx=18, pady=(12, 2))
        self.status_label = self._label(status_panel, self.status.get(), 16, "#ffbd69", "bold")
        self.status_label.pack(anchor="w", padx=18, pady=(0, 12))
        log_panel = tk.Frame(body, bg="#0d1728", highlightbackground="#1b304a", highlightthickness=1)
        log_panel.pack(fill="both", expand=True)
        self._label(log_panel, "LIVE SECURITY EVENTS", 11, "#55e6c1", "bold").pack(anchor="w", padx=18, pady=12)
        self.log = tk.Text(log_panel, bg="#07101d", fg="#b9cce2", insertbackground="white", relief="flat", wrap="word", font=("Consolas", 9), height=14)
        self.log.pack(fill="both", expand=True, padx=18, pady=(0, 14))
        footer = tk.Frame(body, bg="#080d18")
        footer.pack(fill="x", pady=(10, 0))
        ttk.Button(footer, text="Check for updates", command=self.check_updates).pack(side="left")
        self._label(footer, "Local user-session monitor · Not a replacement for Microsoft Defender", 8, "#71849d").pack(side="right")

    def _browse(self):
        selected = filedialog.askdirectory(initialdir=self.watch_path.get() or str(Path.home()))
        if selected:
            self.watch_path.set(selected)

    def _write(self, message):
        self.log.insert("end", message + "\n")
        self.log.see("end")

    def start(self):
        if self.process and self.process.poll() is None:
            return
        target = Path(self.watch_path.get()).expanduser()
        if not target.is_dir():
            messagebox.showerror("VORTEX", "Select an existing folder to monitor.")
            return
        command = [sys.executable, "-m", "vortex.agent", "--watch", str(target), "--threshold", str(self.threshold.get())]
        if self.auto_quarantine.get():
            confirmed = messagebox.askyesno("Confirm automatic quarantine", "VORTEX may move files it considers high risk. False positives can disrupt files. Continue?")
            if not confirmed:
                return
            command.append("--auto-quarantine")
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        self.process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, creationflags=creationflags)
        threading.Thread(target=self._reader, args=(self.process,), daemon=True).start()
        self.status.set("PROTECTION STARTING")
        self.status_label.config(text=self.status.get(), fg="#ffbd69")
        self._write("Starting directory monitor: " + str(target))

    def _reader(self, process):
        for line in process.stdout:
            self.events.put(line.rstrip())
        self.events.put("__PROCESS_ENDED__")

    def _poll_events(self):
        while not self.events.empty():
            line = self.events.get()
            if line.startswith("UPDATE_AVAILABLE:"):\n                parts = line.split(":", 2)\n                tag = parts[1] if len(parts) > 1 else "latest"\n                url = parts[2] if len(parts) > 2 else ""\n                messagebox.showinfo("VORTEX updates", "Latest GitHub release: " + tag + ("\\n" + url if url else ""))\n                continue\n            if line.startswith("UPDATE_ERROR:"):\n                messagebox.showwarning("VORTEX updates", "Could not check releases: " + line.partition(":")[2])\n                continue\n            if line == "__PROCESS_ENDED__":
                self.status.set("PROTECTION OFFLINE")
                self.status_label.config(text=self.status.get(), fg="#ffbd69")
                self.process = None
                self._write("Protection process stopped.")
                continue
            try:
                data = json.loads(line)
                if data.get("status") == "protected":
                    self.status.set("REAL-TIME MONITORING ACTIVE")
                    self.status_label.config(text=self.status.get(), fg="#55e6c1")
                    self._write("Monitoring: " + data.get("directory", ""))
                elif "risk_score" in data:
                    self._write("[{}] {} | risk {} | {}".format(data.get("verdict", "SCAN"), data.get("file_name", data.get("path", "file")), data.get("risk_score", "?"), ", ".join(data.get("reasons", []))))
                    self._notify("VORTEX detection", "{} risk score {}".format(data.get("verdict", "Alert"), data.get("risk_score", "?")))
                else:
                    self._write(line)
            except json.JSONDecodeError:
                self._write(line)
        self.root.after(250, self._poll_events)

    def _notify(self, title, message):
        if os.name == "nt":
            script = "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show(" + "'" + message.replace("'", "''") + "','" + title + "') | Out-Null"
            try:
                subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except OSError:
                pass

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self._write("Stop requested.")

    def check_updates(self):
        def worker():
            try:
                request = Request("https://api.github.com/repos/" + REPO + "/releases/latest", headers={"Accept": "application/vnd.github+json", "User-Agent": "VORTEX-Desktop"})
                with urlopen(request, timeout=8) as response:
                    release = json.loads(response.read().decode("utf-8"))
                tag = release.get("tag_name", "latest")
                url = release.get("html_url", "")
                self.events.put("UPDATE_AVAILABLE:" + tag + ":" + url)
            except Exception as exc:
                self.events.put("UPDATE_ERROR:" + str(exc))
        threading.Thread(target=worker, daemon=True).start()
        self._write("Checking GitHub releases...")

    def _close(self):
        self.stop()
        self.root.destroy()

if __name__ == "__main__":
    window = tk.Tk()
    VortexDesktop(window)
    window.mainloop()
