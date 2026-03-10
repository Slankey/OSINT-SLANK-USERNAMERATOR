#!/usr/bin/env python3
"""
OSINT Footprint Analyzer - GUI Launcher
Double-click to run. Enter a username, pick output, hit Scan.
"""

import os
import sys
import threading
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from datetime import datetime
from pathlib import Path

# Ensure we can import from the same directory
sys.path.insert(0, str(Path(__file__).parent))

import osint_analyzer as osint


class OSINTApp:
    def __init__(self, root):
        self.root = root
        self.root.title("OSINT Footprint Analyzer")
        self.root.configure(bg="#0a0a0a")
        self.root.geometry("720x620")
        self.root.minsize(600, 500)
        self.scanning = False

        self._build_ui()

    def _build_ui(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Dark.TFrame", background="#0a0a0a")
        style.configure("Dark.TLabel", background="#0a0a0a", foreground="#c0c0c0",
                         font=("Courier New", 10))
        style.configure("Title.TLabel", background="#0a0a0a", foreground="#00ff88",
                         font=("Courier New", 12, "bold"))
        style.configure("Dark.TEntry", fieldbackground="#1a1a1a", foreground="#c0c0c0",
                         insertcolor="#00ff88")
        style.configure("Green.TButton", background="#1a3a1a", foreground="#00ff88",
                         font=("Courier New", 11, "bold"), borderwidth=1)
        style.map("Green.TButton",
                  background=[("active", "#2a5a2a"), ("disabled", "#111")])
        style.configure("Dark.TCheckbutton", background="#0a0a0a", foreground="#c0c0c0",
                         font=("Courier New", 10))
        style.map("Dark.TCheckbutton", background=[("active", "#0a0a0a")])

        main = ttk.Frame(self.root, style="Dark.TFrame", padding=15)
        main.pack(fill=tk.BOTH, expand=True)

        # Banner
        banner_text = (
            "  ___  ____ ___ _   _ _____\n"
            " / _ \\/ ___|_ _| \\ | |_   _|\n"
            "| | | \\___ \\| ||  \\| | | |\n"
            "| |_| |___) | || |\\  | | |\n"
            " \\___/|____/___|_| \\_| |_|\n"
        )
        banner = tk.Label(main, text=banner_text, bg="#0a0a0a", fg="#00ff88",
                          font=("Courier New", 9), justify=tk.LEFT, anchor="w")
        banner.pack(anchor="w")

        ttk.Label(main, text="Footprint Analyzer v2.0", style="Title.TLabel").pack(anchor="w", pady=(0, 10))

        # Username row
        row1 = ttk.Frame(main, style="Dark.TFrame")
        row1.pack(fill=tk.X, pady=5)
        ttk.Label(row1, text="Username:", style="Dark.TLabel").pack(side=tk.LEFT)
        self.username_var = tk.StringVar()
        self.username_entry = tk.Entry(row1, textvariable=self.username_var,
                                        bg="#1a1a1a", fg="#00ff88", insertbackground="#00ff88",
                                        font=("Courier New", 11), relief=tk.FLAT, bd=2)
        self.username_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(8, 0))
        self.username_entry.bind("<Return>", lambda e: self._start_scan())

        # Steam URL row (optional)
        row1b = ttk.Frame(main, style="Dark.TFrame")
        row1b.pack(fill=tk.X, pady=3)
        ttk.Label(row1b, text="Steam URL:", style="Dark.TLabel").pack(side=tk.LEFT)
        self.steam_var = tk.StringVar()
        tk.Entry(row1b, textvariable=self.steam_var,
                 bg="#1a1a1a", fg="#c0c0c0", insertbackground="#00ff88",
                 font=("Courier New", 10), relief=tk.FLAT, bd=2).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(8, 0))

        # Output options
        row2 = ttk.Frame(main, style="Dark.TFrame")
        row2.pack(fill=tk.X, pady=(10, 5))
        ttk.Label(row2, text="Output:", style="Dark.TLabel").pack(side=tk.LEFT)

        self.opt_terminal = tk.BooleanVar(value=True)
        self.opt_html = tk.BooleanVar(value=True)
        self.opt_txt = tk.BooleanVar(value=False)

        ttk.Checkbutton(row2, text="Terminal", variable=self.opt_terminal,
                         style="Dark.TCheckbutton").pack(side=tk.LEFT, padx=(12, 8))
        ttk.Checkbutton(row2, text="HTML Report", variable=self.opt_html,
                         style="Dark.TCheckbutton").pack(side=tk.LEFT, padx=8)
        ttk.Checkbutton(row2, text="Text Report", variable=self.opt_txt,
                         style="Dark.TCheckbutton").pack(side=tk.LEFT, padx=8)

        # Scan button
        self.scan_btn = ttk.Button(main, text="[ SCAN ]", style="Green.TButton",
                                    command=self._start_scan)
        self.scan_btn.pack(fill=tk.X, pady=10, ipady=4)

        # Progress
        self.progress_var = tk.StringVar(value="Ready")
        ttk.Label(main, textvariable=self.progress_var, style="Dark.TLabel").pack(anchor="w")

        # Log output
        self.log = scrolledtext.ScrolledText(main, bg="#0a0a0a", fg="#c0c0c0",
                                              insertbackground="#00ff88",
                                              font=("Courier New", 9),
                                              relief=tk.FLAT, bd=1, wrap=tk.WORD,
                                              state=tk.DISABLED, height=18)
        self.log.pack(fill=tk.BOTH, expand=True, pady=(5, 0))

        # Tag configs for colored output
        self.log.tag_configure("hit", foreground="#00ff88")
        self.log.tag_configure("miss", foreground="#555555")
        self.log.tag_configure("breach", foreground="#ff4444")
        self.log.tag_configure("header", foreground="#ff6600")
        self.log.tag_configure("info", foreground="#4488ff")

        self.username_entry.focus_set()

    def _log(self, text, tag=None):
        self.log.configure(state=tk.NORMAL)
        if tag:
            self.log.insert(tk.END, text + "\n", tag)
        else:
            self.log.insert(tk.END, text + "\n")
        self.log.see(tk.END)
        self.log.configure(state=tk.DISABLED)

    def _clear_log(self):
        self.log.configure(state=tk.NORMAL)
        self.log.delete("1.0", tk.END)
        self.log.configure(state=tk.DISABLED)

    def _start_scan(self):
        username = self.username_var.get().strip()
        if not username:
            messagebox.showwarning("Input Required", "Please enter a username.")
            return
        if self.scanning:
            return

        self.scanning = True
        self.scan_btn.configure(state=tk.DISABLED)
        self._clear_log()
        self._log(f"Starting scan for: {username}", "header")
        self._log(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "info")
        self._log(f"Platforms: {len(osint.PLATFORMS) + 2}", "info")
        self._log("-" * 50)

        thread = threading.Thread(target=self._run_scan, args=(username,), daemon=True)
        thread.start()

    def _run_scan(self, username):
        steam_url = self.steam_var.get().strip() or None
        results = []
        tasks = []

        for (pname, url_template, category, signals) in osint.PLATFORMS:
            url = url_template.replace("{username}", username)
            tasks.append((pname, url, category, signals, username))

        total = len(tasks) + 2
        done = 0

        from concurrent.futures import ThreadPoolExecutor, as_completed

        def _check(task):
            pname, url, category, signals, u = task
            return osint.check_platform(pname, url, category, signals, u)

        with ThreadPoolExecutor(max_workers=osint.MAX_WORKERS) as pool:
            futures = {}
            for task in tasks:
                futures[pool.submit(_check, task)] = task[0]
            futures[pool.submit(osint.check_github_api, username)] = "GitHub (API)"
            futures[pool.submit(osint.check_hibp, username)] = "HaveIBeenPwned"

            for future in as_completed(futures):
                done += 1
                pname = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                    found = result.get("found")
                    if found:
                        status = result.get("status", "FOUND")
                        tag = "breach" if result.get("type") == "breach" else "hit"
                        self.root.after(0, self._log, f"  [+] {pname}: {status}", tag)
                    else:
                        self.root.after(0, self._log, f"  [-] {pname}", "miss")
                except Exception:
                    results.append({"platform": pname, "found": False, "category": "unknown",
                                    "note": "exception"})
                    self.root.after(0, self._log, f"  [!] {pname}: error", "miss")

                self.root.after(0, self._update_progress, f"Scanning... [{done}/{total}]")

        if steam_url:
            self.root.after(0, self._log, "  [*] Checking Steam direct URL...", "info")
            results.append(osint.check_steam_direct(steam_url))

        # Done scanning - show summary and generate reports
        self.root.after(0, self._finish_scan, username, results)

    def _update_progress(self, text):
        self.progress_var.set(text)

    def _finish_scan(self, username, results):
        hits = [r for r in results if r.get("found")]
        misses = [r for r in results if not r.get("found")]
        breach_count = sum(len(r.get("breaches", [])) for r in hits)

        self._log("")
        self._log("=" * 50, "header")
        self._log("  RESULTS SUMMARY", "header")
        self._log("=" * 50, "header")
        self._log(f"  Target      : {username}")
        self._log(f"  Checked     : {len(results)} platforms")
        self._log(f"  Hits        : {len(hits)}", "hit")
        self._log(f"  Breaches    : {breach_count}", "breach" if breach_count else None)
        self._log("-" * 50)

        if hits:
            categories = {}
            for h in hits:
                cat = h.get("category", "other")
                categories.setdefault(cat, []).append(h)

            for cat, cat_hits in sorted(categories.items()):
                self._log(f"\n  -- {cat.upper()} --", "header")
                for h in cat_hits:
                    status = h.get("status", "FOUND")
                    tag = "breach" if h.get("type") == "breach" else "hit"
                    self._log(f"    [{h['platform']}] {status}", tag)
                    if h.get("url"):
                        self._log(f"      {h['url']}", "info")
                    if h.get("breaches"):
                        for b in h["breaches"]:
                            self._log(f"        - {b}", "breach")
                    if h.get("details"):
                        for k, v in h["details"].items():
                            self._log(f"      {k}: {v}")

        # Generate reports
        out_dir = Path(__file__).parent / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        generated = []

        if self.opt_html.get():
            html_path = out_dir / f"osint_{username}_{ts}.html"
            try:
                osint.generate_html_report(username, results, html_path)
                generated.append(str(html_path))
                self._log(f"\n  [+] HTML report: {html_path}", "info")
            except Exception as e:
                self._log(f"\n  [!] HTML report failed: {e}", "breach")

        if self.opt_txt.get():
            txt_path = out_dir / f"osint_{username}_{ts}.txt"
            try:
                osint.generate_txt_report(username, results, txt_path)
                generated.append(str(txt_path))
                self._log(f"  [+] Text report: {txt_path}", "info")
            except Exception as e:
                self._log(f"  [!] Text report failed: {e}", "breach")

        self._log(f"\n  Done. {len(hits)} accounts found across {len(results)} platforms.", "hit")
        self.progress_var.set(f"Done — {len(hits)} hits across {len(results)} platforms")

        # Auto-open HTML report in browser
        if self.opt_html.get() and generated:
            self._log("  Opening HTML report in browser...", "info")
            import webbrowser
            webbrowser.open(generated[0])

        self.scanning = False
        self.scan_btn.configure(state=tk.NORMAL)


def main():
    root = tk.Tk()
    root.iconname("OSINT")
    app = OSINTApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
