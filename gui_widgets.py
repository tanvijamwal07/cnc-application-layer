"""LogView: the live, filterable, colour-coded application-event console."""
import csv
import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk

import config
import protocol_info as pi
from analytics_lab import csv_safe
from gui_theme import *

MAX_LINES = 2500
ARROW = {"TX": "-->  TX", "RX": "<--  RX"}


class LogView(ctk.CTkFrame):
    """
    protocol=None  -> shows every protocol and offers a protocol filter
    protocol="FTP" -> locked to one protocol (used on the protocol pages)
    """

    def __init__(self, parent, app, protocol=None, title="Live application events", height=None):
        super().__init__(parent, fg_color=CARD, corner_radius=10, border_width=1, border_color=BORDER)
        self.app, self.locked = app, protocol
        self.filter = tk.StringVar(value=protocol or "ALL")
        self.query = tk.StringVar(value="")
        self.follow = tk.BooleanVar(value=True)
        self.shown = 0

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", padx=12, pady=(10, 4))
        ctk.CTkLabel(bar, text=title.upper(), font=font(11, "bold"), text_color=MUTED).pack(side="left")
        ctk.CTkButton(bar, text="Export CSV", width=84, height=26, fg_color=CARD_HI, hover_color=BORDER,
                      command=self.export).pack(side="right", padx=(6, 0))
        ctk.CTkButton(bar, text="Clear", width=60, height=26, fg_color=CARD_HI, hover_color=BORDER,
                      command=self.app.clear_events).pack(side="right", padx=(6, 0))
        ctk.CTkCheckBox(bar, text="Follow", variable=self.follow, width=20, checkbox_width=16, checkbox_height=16,
                        font=font(12), text_color=MUTED).pack(side="right", padx=(6, 6))
        search = ctk.CTkEntry(bar, placeholder_text="Search the log…", width=170, height=26, fg_color=LOGBG,
                              border_color=BORDER)
        search.pack(side="right", padx=(6, 0))
        search.bind("<KeyRelease>", lambda _e: (self.query.set(search.get()), self.redraw()))
        if protocol is None:
            ctk.CTkOptionMenu(bar, values=["ALL"] + pi.ORDER, variable=self.filter, width=100, height=26,
                              fg_color=CARD_HI, button_color=BORDER, command=lambda _v: self.redraw()
                              ).pack(side="right", padx=(6, 0))

        self.box = ctk.CTkTextbox(self, fg_color=LOGBG, font=font(12, mono=True), wrap="none",
                                  corner_radius=8, border_width=0, **({"height": height} if height else {}))
        self.box.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self.box.configure(state="disabled")
        self.count = ctk.CTkLabel(self, text="", font=font(11), text_color=MUTED)
        self.count.pack(anchor="w", padx=12, pady=(0, 8))
        t = self.box.tag_config
        t("time", foreground="#5d7090"); t("TX", foreground=ACCENT); t("RX", foreground=GOOD)
        t("**", foreground="#7f90ab"); t("msg", foreground="#d7e1f0"); t("note", foreground="#9fb0c9")
        for name in pi.ORDER:
            t("p_" + name, foreground=pi.color(name))

    # ------------------------------------------------------------------
    def matches(self, e):
        if self.filter.get() not in ("ALL", e["protocol"]):
            return False
        q = self.query.get().strip().lower()
        return not q or q in e["message"].lower() or q in e["protocol"].lower()

    def _insert(self, events):
        for e in events:
            if not self.matches(e):
                continue
            d = e["direction"]
            self.box.insert("end", e["timestamp"] + "  ", "time")
            self.box.insert("end", f"{e['protocol']:<7}", "p_" + e["protocol"])
            self.box.insert("end", f"{ARROW.get(d, '  *   '):<9}", d if d in ("TX", "RX") else "**")
            self.box.insert("end", e["message"] + "\n", "msg" if d in ("TX", "RX") else "note")
            self.shown += 1

    def append(self, events):
        if not events:
            return
        self.box.configure(state="normal")
        self._insert(events)
        if self.shown > MAX_LINES + 500:
            self.box.delete("1.0", f"{self.shown - MAX_LINES + 1}.0")
            self.shown = MAX_LINES
        if self.follow.get():
            self.box.see("end")
        self.box.configure(state="disabled")
        self._counter()

    def redraw(self):
        self.box.configure(state="normal")
        self.box.delete("1.0", "end")
        self.shown = 0
        self._insert(list(self.app.events)[-6000:])
        if self.follow.get():
            self.box.see("end")
        self.box.configure(state="disabled")
        self._counter()

    def _counter(self):
        self.count.configure(text=f"{self.shown} lines shown   ·   TX/RX are endpoint log directions, not packet counts")

    def export(self):
        rows = [e for e in self.app.events if self.matches(e)]
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                            initialfile="netlayer-events.csv")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["id", "date", "time", "protocol", "direction", "message", "thread"])
                for e in rows:
                    w.writerow([e["id"], e.get("date", ""), e["timestamp"], e["protocol"], e["direction"],
                                csv_safe(e["message"]), e.get("thread", "")])
            messagebox.showinfo("Export complete", f"{len(rows)} events written to\n{path}")
        except OSError as err:
            messagebox.showerror("Export failed", str(err))
