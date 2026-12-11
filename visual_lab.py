"""
visual_lab.py - the analysis pages of the desktop GUI:

    TimelinePage    live endpoint-event timeline (one lane per protocol)
    OsiPage         conceptual encapsulation explorer
    ReferencePage   protocol reference table
    AnalyticsPage   SQLite history chart / table, CSV export, offline PCAP

Everything shown here is derived from the application log events or from
static reference data.  Nothing is captured from the network interface.
"""
import csv
import os
import tempfile
import time
import tkinter as tk
from tkinter import filedialog, messagebox

import customtkinter as ctk

import analytics_lab as an
import config
import protocol_info as pi
import gui_theme as T
from gui_theme import *


# ==================================================================== timeline
class TimelinePage(ctk.CTkFrame):
    WINDOWS = {"15 seconds": 15, "1 minute": 60, "5 minutes": 300, "30 minutes": 1800}

    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.window = tk.StringVar(value="1 minute")
        self.proto = tk.StringVar(value="ALL")
        self.paused = False
        self.frozen_now = None
        self.visible = False

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(bar, text="Window", font=font(12), text_color=MUTED).pack(side="left", padx=(2, 6))
        ctk.CTkOptionMenu(bar, values=list(self.WINDOWS), variable=self.window, width=120, height=28,
                          fg_color=CARD_HI, button_color=BORDER, command=lambda _v: self.redraw()).pack(side="left")
        ctk.CTkLabel(bar, text="Protocol", font=font(12), text_color=MUTED).pack(side="left", padx=(16, 6))
        ctk.CTkOptionMenu(bar, values=["ALL"] + pi.ORDER, variable=self.proto, width=100, height=28,
                          fg_color=CARD_HI, button_color=BORDER, command=lambda _v: self.redraw()).pack(side="left")
        self.pause_btn = ctk.CTkButton(bar, text="Pause", width=80, height=28, fg_color=CARD_HI,
                                       hover_color=BORDER, command=self.toggle)
        self.pause_btn.pack(side="left", padx=16)
        ctk.CTkLabel(bar, text="▲ TX (sent)    ▼ RX (received)    • internal event", font=font(12),
                     text_color=MUTED).pack(side="right", padx=4)

        frame = card(self)
        frame.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(frame, bg=LOGBG, highlightthickness=0)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=8)
        self.canvas.bind("<Configure>", lambda _e: self.redraw())
        ctk.CTkLabel(self, text="Application log events, not captured packets. One protocol exchange can produce "
                                "several events, and events on both endpoints can describe the same message.",
                     font=font(11), text_color=MUTED, wraplength=900, justify="left").pack(anchor="w", pady=(8, 0))

    def toggle(self):
        self.paused = not self.paused
        self.frozen_now = time.time() if self.paused else None
        self.pause_btn.configure(text="Resume" if self.paused else "Pause")
        self.redraw()

    def tick(self):
        if not self.paused:
            self.redraw()

    def redraw(self):
        c = self.canvas
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 200 or h < 100:
            return
        names = pi.ORDER if self.proto.get() == "ALL" else [self.proto.get()]
        span = self.WINDOWS[self.window.get()]
        now = self.frozen_now or time.time()
        left, right, top, bottom = 92, 62, 12, 30
        lane_h = (h - top - bottom) / len(names)
        plot_w = w - left - right
        t0 = now - span
        counts = {n: 0 for n in names}
        # lane backgrounds + labels
        for i, n in enumerate(names):
            y = top + i * lane_h
            c.create_rectangle(left, y + 2, w - right, y + lane_h - 2, fill="#0c1424" if i % 2 else "#0f192d", outline="")
            c.create_text(12, y + lane_h / 2, text=n, anchor="w", fill=pi.color(n), font=(T.UI, 10, "bold"))
        # time grid
        for k in range(0, 6):
            x = left + plot_w * k / 5
            c.create_line(x, top, x, h - bottom, fill="#1a2a45")
            label = "now" if k == 5 else f"-{span * (5 - k) / 5:.0f}s"
            c.create_text(x, h - bottom + 14, text=label, fill=MUTED, font=(T.UI, 9))
        index = {n: i for i, n in enumerate(names)}
        for e in self.app.events:
            n = e["protocol"]
            ts = e.get("epoch")
            if n not in index or ts is None or ts < t0 or ts > now:
                continue
            counts[n] += 1
            x = left + (ts - t0) / span * plot_w
            y = top + index[n] * lane_h
            mid = y + lane_h / 2
            col = pi.color(n)
            d = e["direction"]
            q = lane_h * 0.28
            if d == "TX":
                c.create_line(x, mid - 1, x, mid - q - 2, fill=col, width=2)
            elif d == "RX":
                c.create_line(x, mid + 1, x, mid + q + 2, fill=col, width=2)
            else:
                c.create_oval(x - 1.5, mid - 1.5, x + 1.5, mid + 1.5, fill="#7f90ab", outline="")
        for n, i in index.items():
            y = top + i * lane_h + lane_h / 2
            c.create_text(w - 10, y, text=str(counts[n]), anchor="e", fill=TEXT if counts[n] else "#3d4f6b",
                          font=(T.UI, 10, "bold"))
        c.create_text(w - 10, 2, text="events", anchor="ne", fill=MUTED, font=(T.UI, 8))
        if not any(counts.values()):
            c.create_text(left + plot_w / 2, h / 2, fill=MUTED, font=(T.UI, 12),
                          text="No events in this window.\nRun a demo or an operation and they appear here live.")


# ======================================================================== OSI
class OsiPage(ctk.CTkFrame):
    STEPS = ["Application data", "Transport segment", "Network packet", "Link-layer frame", "Bits on the wire"]

    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.proto = tk.StringVar(value="HTTP")
        self.step = tk.IntVar(value=5)
        self.grid_columnconfigure(0, weight=2, uniform="o")
        self.grid_columnconfigure(1, weight=3, uniform="o")
        self.grid_rowconfigure(0, weight=1)

        left = card(self)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        top = ctk.CTkFrame(left, fg_color="transparent")
        top.pack(fill="x", padx=14, pady=(12, 4))
        ctk.CTkLabel(top, text="Protocol", font=font(12), text_color=MUTED).pack(side="left")
        ctk.CTkOptionMenu(top, values=pi.ORDER, variable=self.proto, width=110, height=28, fg_color=CARD_HI,
                          button_color=BORDER, command=lambda _v: self.draw()).pack(side="left", padx=8)
        self.stack = tk.Canvas(left, bg=CARD, highlightthickness=0)
        self.stack.pack(fill="both", expand=True, padx=10, pady=8)
        self.stack.bind("<Configure>", lambda _e: self.draw())

        right = card(self)
        right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ctk.CTkLabel(right, text="Encapsulation — sending one message", font=font(15, "bold")).pack(
            anchor="w", padx=16, pady=(12, 2))
        self.caption = ctk.CTkLabel(right, text="", font=font(12), text_color=MUTED, wraplength=520, justify="left")
        self.caption.pack(anchor="w", padx=16)
        self.pdu = tk.Canvas(right, bg=CARD, highlightthickness=0, height=170)
        self.pdu.pack(fill="x", padx=10, pady=10)
        self.pdu.bind("<Configure>", lambda _e: self.draw())
        sl = ctk.CTkFrame(right, fg_color="transparent")
        sl.pack(fill="x", padx=16)
        ctk.CTkLabel(sl, text="Step down the stack", font=font(12), text_color=MUTED).pack(anchor="w")
        ctk.CTkSlider(sl, from_=1, to=5, number_of_steps=4, variable=self.step,
                      command=lambda _v: self.draw()).pack(fill="x", pady=4)
        self.step_label = ctk.CTkLabel(sl, text="", font=font(13, "bold"), text_color=ACCENT)
        self.step_label.pack(anchor="w")
        self.notes = ctk.CTkTextbox(right, fg_color=LOGBG, height=130, font=font(12), corner_radius=8,
                                    wrap="word")
        self.notes.pack(fill="both", expand=True, padx=14, pady=(8, 14))
        self.draw()

    def sizes(self):
        n = self.proto.get()
        payload = pi.INFO[n][7]
        tls = pi.TLS_OVERHEAD if pi.uses_tls(n) else 0
        l4 = 8 if pi.transport(n) == "UDP" else 20
        return payload, tls, l4

    def draw(self):
        n = self.proto.get()
        payload, tls, l4 = self.sizes()
        step = int(round(self.step.get()))
        self._draw_stack(n)
        self._draw_pdu(n, payload, tls, l4, step)
        tr = pi.transport(n)
        self.step_label.configure(text=f"{step}. {self.STEPS[step - 1]}")
        total_ip = 20 + l4 + tls + payload
        text = {
            1: f"{n} builds its message ({payload} bytes in this example).",
            2: f"{tr} adds a {l4}-byte header with source and destination ports ({config.port(n)} is the lab port)."
               + (f" TLS first wraps the data in a record (+{tls} bytes)." if tls else ""),
            3: f"IPv4 adds a 20-byte header with source and destination addresses (127.0.0.1 here). Packet: {total_ip} bytes.",
            4: f"Ethernet adds a 14-byte header and a 4-byte FCS. Frame: {total_ip + 18} bytes. "
               "On loopback the operating system skips this step; it is shown for the concept.",
            5: "The frame is converted to signals. Loopback never reaches a physical medium.",
        }[step]
        self.caption.configure(text=text)
        self.notes.configure(state="normal")
        self.notes.delete("1.0", "end")
        full, purpose, rfc, model, sec, mods, _, _ = pi.INFO[n]
        lab, real, tr_name = config.PORTS[n]
        self.notes.insert("1.0", f"{n} — {full}\n{purpose}\n\nSpecification: {rfc}\nService model: {model}\n"
                                 f"Security: {sec}\nLab port {lab} (standard port {real}), transport {tr_name}\n\n"
                                 "Conceptual diagram: header sizes are the minimum for IPv4 / TCP / UDP / Ethernet and the "
                                 "payload is a typical example, not a measured capture.")
        self.notes.configure(state="disabled")

    def _draw_stack(self, n):
        c = self.stack
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 100:
            return
        rows = pi.OSI_LAYERS
        rh = (h - 30) / len(rows)
        hot = {7}
        if pi.uses_tls(n) or n == "SSH":
            hot |= {5, 6}
        hot |= {4, 3}
        for i, (num, name, desc, pdu) in enumerate(rows):
            y = 5 + i * rh
            on = num in hot
            main = num == 7
            fill = "#17406b" if main else ("#1b3153" if on else "#101b30")
            c.create_rectangle(8, y + 2, w - 8, y + rh - 2, fill=fill, outline=ACCENT if main else BORDER)
            c.create_text(18, y + rh / 2, text=f"{num}", anchor="w", fill=ACCENT if on else MUTED, font=(T.UI, 14, "bold"))
            c.create_text(44, y + rh / 2 - 7, text=name, anchor="w", fill=TEXT if on else MUTED, font=(T.UI, 11, "bold"))
            c.create_text(44, y + rh / 2 + 8, text=pdu, anchor="w", fill=MUTED, font=(T.UI, 9))
        c.create_text(w / 2, h - 4, text="highlighted: layers this protocol uses or relies on", fill=MUTED,
                      font=(T.UI, 8), anchor="s")

    def _draw_pdu(self, n, payload, tls, l4, step):
        c = self.pdu
        c.delete("all")
        w = c.winfo_width()
        if w < 100:
            return
        parts = []
        if step >= 4:
            parts.append(("Eth\n14", 14, "#475569"))
        if step >= 3:
            parts.append(("IPv4\n20", 20, "#0e7490"))
        if step >= 2:
            parts.append((f"{pi.transport(n)}\n{l4}", l4, "#6d28d9"))
            if tls:
                parts.append((f"TLS\n{tls}", tls, "#047857"))
        parts.append((f"{n} data\n{payload}", payload, pi.color(n)))
        if step >= 4:
            parts.append(("FCS\n4", 4, "#475569"))
        total = sum(p[1] for p in parts)
        usable = w - 24
        x = 12
        minw = 34
        widths = [max(minw, usable * p[1] / total) for p in parts]
        scale = usable / sum(widths)
        for (label, size, col), wd in zip(parts, widths):
            wd *= scale
            c.create_rectangle(x, 40, x + wd - 3, 110, fill=col, outline="")
            c.create_text(x + wd / 2 - 1, 75, text=label, fill="#ffffff", font=(T.UI, 9, "bold"), justify="center")
            x += wd
        c.create_text(12, 14, anchor="w", fill=TEXT, font=(T.UI, 11, "bold"),
                      text=f"{self.STEPS[step - 1]} — {total} bytes" if step < 5 else f"Bit stream — {total * 8} bits")
        c.create_text(12, 140, anchor="w", fill=MUTED, font=(T.UI, 9),
                      text="widths exaggerate small headers so every field stays readable")


# ================================================================== reference
class ReferencePage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        ctk.CTkLabel(self, text="Every protocol in the laboratory: transport, ports, specification and what each "
                                "implementation demonstrates.", font=font(12), text_color=MUTED).pack(anchor="w", pady=(0, 8))
        cols = ("Protocol", "Name", "Transport", "Lab port", "Standard", "Specification", "Service model", "Security")
        frame, tree = make_tree(self, cols, (80, 220, 80, 70, 70, 130, 250, 190), height=14)
        frame.pack(fill="both", expand=True)
        for r in pi.table_rows():
            tree.insert("", "end", values=r[:8])
        ctk.CTkLabel(self, text="Plaintext protocols (HTTP, FTP, SMTP, POP3, Telnet, IMAP) are restricted to loopback and use "
                                "fixed laboratory accounts. The TLS / SSH variants verify a generated local certificate or "
                                "pinned host key.", font=font(11), text_color=MUTED, wraplength=1000,
                     justify="left").pack(anchor="w", pady=(8, 0))


# ================================================================== analytics
class AnalyticsPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.proto = tk.StringVar(value="ALL")
        self.direction = tk.StringVar(value="ALL")
        self.pcap_rows = []

        tabs = ctk.CTkTabview(self, fg_color=PANEL, segmented_button_selected_color=CARD_HI,
                              segmented_button_unselected_color=PANEL, corner_radius=10)
        tabs.pack(fill="both", expand=True)
        self.history = tabs.add("Event history")
        self.capture = tabs.add("Capture inspector")
        self._build_history()
        self._build_capture()

    # -------------------------------------------------------------- history
    def _build_history(self):
        p = self.history
        bar = ctk.CTkFrame(p, fg_color="transparent")
        bar.pack(fill="x", pady=(2, 6))
        for label, var, values in (("Protocol", self.proto, ["ALL"] + pi.ORDER),
                                   ("Direction", self.direction, ["ALL", "TX", "RX", "**"])):
            ctk.CTkLabel(bar, text=label, font=font(12), text_color=MUTED).pack(side="left", padx=(0, 6))
            ctk.CTkOptionMenu(bar, values=values, variable=var, width=90, height=28, fg_color=CARD_HI,
                              button_color=BORDER, command=lambda _v: self.refresh()).pack(side="left", padx=(0, 14))
        for text, cmd in (("Clear history", self.clear), ("Export CSV", self.export), ("Refresh", self.refresh)):
            ctk.CTkButton(bar, text=text, width=96, height=28, fg_color=CARD_HI, hover_color=BORDER,
                          command=cmd).pack(side="right", padx=4)
        self.chart = tk.Canvas(p, bg=LOGBG, highlightthickness=0, height=240)
        self.chart.pack(fill="x", pady=(0, 8))
        self.chart.bind("<Configure>", lambda _e: self.draw_chart())
        cols = ("Date", "Time", "Protocol", "Direction")
        frame, self.tree = make_tree(p, cols, (140, 140, 140, 120), height=7)
        frame.pack(fill="both", expand=True)
        self.note = ctk.CTkLabel(p, text="", font=font(11), text_color=MUTED)
        self.note.pack(anchor="w", pady=(6, 0))
        self.summary = {}

    def refresh(self):
        store = self.app.store
        if store is None:
            self.note.configure(text="Analytics database unavailable (could not open the SQLite file).")
            return
        self.app.flush_store()
        self.summary = store.summary(self.proto.get(), self.direction.get())
        self.draw_chart()
        self.tree.delete(*self.tree.get_children())
        for r in store.rows(self.proto.get(), self.direction.get()):
            self.tree.insert("", "end", values=r)
        total = store.count()
        self.note.configure(text=f"{total} events stored in {store.path}  ·  chart: latest {an.CHART_LIMIT} matches, "
                                 f"table: latest {an.TABLE_LIMIT}  ·  metadata only, no message bodies are saved")

    def draw_chart(self):
        c = self.chart
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        names = [n for n in pi.ORDER if n in self.summary]
        if w < 200:
            return
        if not names:
            c.create_text(w / 2, h / 2, fill=MUTED, font=(T.UI, 12),
                          text="No stored events match. Run an operation, then press Refresh.")
            return
        left, bottom, top = 40, 34, 40
        totals = {n: sum(self.summary[n].values()) for n in names}
        peak = max(totals.values())
        bw = (w - left - 20) / len(names)
        c.create_line(left, top, left, h - bottom, fill="#26395a")
        for k in range(0, 5):
            y = h - bottom - (h - bottom - top) * k / 4
            c.create_line(left, y, w - 10, y, fill="#13213a")
            c.create_text(left - 6, y, text=str(round(peak * k / 4)), anchor="e", fill=MUTED, font=(T.UI, 8))
        for i, n in enumerate(names):
            x = left + i * bw + bw * 0.18
            y = h - bottom
            for d, shade in (("TX", 1.0), ("RX", 0.62), ("**", 0.32)):
                v = self.summary[n].get(d, 0)
                if not v:
                    continue
                ht = (h - bottom - top) * v / peak
                c.create_rectangle(x, y - ht, x + bw * 0.64, y, outline="", fill=_shade(pi.color(n), shade))
                y -= ht
            c.create_text(x + bw * 0.32, y - 8, text=str(totals[n]), fill=TEXT, font=(T.UI, 9, "bold"))
            c.create_text(x + bw * 0.32, h - bottom + 14, text=n, fill=pi.color(n), font=(T.UI, 9, "bold"))
        c.create_text(left + 6, 12, anchor="w", fill=MUTED, font=(T.UI, 9),
                      text="events per protocol — bright: TX, medium: RX, dim: internal")

    def clear(self):
        if self.app.store and messagebox.askyesno("Clear history", "Delete every stored event metadata row?"):
            self.app.store.clear()
            self.refresh()

    def export(self):
        if not self.app.store:
            return
        rows = self.app.store.rows(self.proto.get(), self.direction.get(), limit=an.CHART_LIMIT)
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                            initialfile="netlayer-analytics.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["date", "time", "protocol", "direction"])
            w.writerows([[an.csv_safe(x) for x in r] for r in rows])
        messagebox.showinfo("Export complete", f"{len(rows)} rows written to\n{path}")

    # -------------------------------------------------------------- capture
    def _build_capture(self):
        p = self.capture
        bar = ctk.CTkFrame(p, fg_color="transparent")
        bar.pack(fill="x", pady=(2, 6))
        ctk.CTkButton(bar, text="Open .pcap file…", width=130, height=30, command=self.open_pcap).pack(side="left")
        ctk.CTkButton(bar, text="Create sample capture", width=160, height=30, fg_color=CARD_HI, hover_color=BORDER,
                      command=self.sample_pcap).pack(side="left", padx=8)
        self.pcap_status = ctk.CTkLabel(bar, text="Offline analysis only — nothing is captured live.",
                                        font=font(12), text_color=MUTED)
        self.pcap_status.pack(side="left", padx=10)
        cols = ("#", "Time offset (s)", "Protocol", "Source", "Destination", "Length")
        frame, self.ptree = make_tree(p, cols, (50, 110, 90, 200, 200, 80), height=9)
        frame.pack(fill="both", expand=True)
        self.pcap_info = ctk.CTkLabel(p, text="", font=font(11), text_color=MUTED, wraplength=980, justify="left")
        self.pcap_info.pack(anchor="w", pady=(6, 0))

    def sample_pcap(self):
        path = os.path.join(tempfile.gettempdir(), "netlayer-sample.pcap")
        an.write_sample_pcap(path)
        self.load_pcap(path, synthetic=True)

    def open_pcap(self):
        path = filedialog.askopenfilename(filetypes=[("Classic pcap", "*.pcap *.cap"), ("All files", "*.*")])
        if path:
            self.load_pcap(path)

    def load_pcap(self, path, synthetic=False):
        try:
            res = an.read_pcap(path)
        except (an.PcapError, OSError) as e:
            self.pcap_status.configure(text=f"Could not read: {e}", text_color=BAD)
            return
        self.ptree.delete(*self.ptree.get_children())
        pk = res["packets"]
        base = pk[0]["time"] if pk else 0
        for x in pk:
            src = x["src"] + (f":{x['sport']}" if x["sport"] else "")
            dst = x["dst"] + (f":{x['dport']}" if x["dport"] else "")
            self.ptree.insert("", "end", values=(x["index"], f"{x['time'] - base:.6f}", x["protocol"], src, dst, x["length"]))
        top = ", ".join(f"{k} ({v})" for k, v in res["endpoints"].most_common(4)) or "none"
        mix = ", ".join(f"{k} {v}" for k, v in res["protocols"].most_common())
        self.pcap_status.configure(text=os.path.basename(path) + ("  (synthetic sample)" if synthetic else ""), text_color=TEXT)
        self.pcap_info.configure(text=f"{len(pk)} packets read" + (f" (first {an.PCAP_PACKET_LIMIT} only)" if res["truncated"] else "")
                                      + f"  ·  protocols: {mix}  ·  busiest endpoints: {top}")


def _shade(hexcolor, f):
    r, g, b = (int(hexcolor[i:i + 2], 16) for i in (1, 3, 5))
    bg = (0x07, 0x0d, 0x1a)
    return "#%02x%02x%02x" % tuple(int(bg[i] + (v - bg[i]) * f) for i, v in enumerate((r, g, b)))
