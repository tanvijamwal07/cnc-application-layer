"""
NetLayer Lab - Application Layer Studio (desktop front end).

    python netlayer_gui.py

A CustomTkinter dashboard over the real socket servers and clients of this
project.  All network work happens in background threads; the Tk main loop
only polls a result queue and the shared event log, so the window never
freezes while a protocol exchange is in progress.

Pages
    Overview          server lifecycle, protocol tiles, combined live log
    12 protocol pages request form, example presets, response, live log
    Timeline          live endpoint-event timeline
    OSI explorer      conceptual encapsulation
    Analytics         SQLite history and offline PCAP inspection
    Reference         protocol table
"""
import queue
import threading
import time
import tkinter as tk
from collections import Counter, deque
from tkinter import messagebox

import customtkinter as ctk

import common
import config
import protocol_info as pi
import run_all
from analytics_lab import EventStore
import gui_theme
from gui_theme import *
from gui_theme import pick_fonts
from gui_widgets import LogView
from visual_lab import AnalyticsPage, OsiPage, ReferencePage, TimelinePage
from workspaces import ProtocolPage

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

TOOLS = [("TIMELINE", "Live timeline", "Event timeline",
          "One lane per protocol. TX points up, RX points down."),
         ("OSI", "OSI explorer", "OSI explorer",
          "Follow one message down the protocol stack."),
         ("ANALYTICS", "Analytics", "Analytics",
          "SQLite history, charts and offline capture inspection."),
         ("REFERENCE", "Protocol reference", "Protocol reference",
          "Ports, transports, specifications and security of all twelve protocols.")]
TOOL_INFO = {k: (title, sub) for k, _, title, sub in TOOLS}


# ==================================================================== overview
class OverviewPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        stats = ctk.CTkFrame(self, fg_color="transparent")
        stats.grid(row=0, column=0, sticky="ew")
        self.cards = {}
        for i, (key, label, color) in enumerate([("servers", "Servers running", ACCENT), ("events", "Log events", TEXT),
                                                 ("tx", "TX log lines", ACCENT), ("rx", "RX log lines", GOOD)]):
            stats.grid_columnconfigure(i, weight=1, uniform="s")
            c = StatCard(stats, label, color)
            c.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 6, 0 if i == 3 else 6))
            self.cards[key] = c

        ctrl = ctk.CTkFrame(self, fg_color="transparent")
        ctrl.grid(row=1, column=0, sticky="ew", pady=10)
        self.btn_start = ctk.CTkButton(ctrl, text="▶  Start all servers", width=150, height=34, command=app.start_servers)
        self.btn_demo = ctk.CTkButton(ctrl, text="⚡  Run all demos", width=140, height=34, fg_color="#0f766e",
                                      hover_color="#115e59", command=lambda: app.run_demos("ALL"))
        self.btn_stop = ctk.CTkButton(ctrl, text="■  Stop servers", width=130, height=34, fg_color=CARD_HI,
                                      hover_color=BORDER, command=app.stop_servers)
        for b in (self.btn_start, self.btn_demo, self.btn_stop):
            b.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(ctrl, text="Servers start automatically the first time you run an operation.",
                     font=font(12), text_color=MUTED).pack(side="left", padx=10)

        grid = ctk.CTkFrame(self, fg_color="transparent")
        grid.grid(row=2, column=0, sticky="ew")
        self.tiles = {}
        for i, n in enumerate(pi.ORDER):
            grid.grid_columnconfigure(i % 6, weight=1, uniform="t")
            t = self._tile(grid, n)
            t.grid(row=i // 6, column=i % 6, sticky="ew", padx=(0 if i % 6 == 0 else 4, 0 if i % 6 == 5 else 4), pady=4)

        self.log = LogView(self, app, protocol=None, height=120)
        self.log.grid(row=3, column=0, sticky="nsew", pady=(8, 0))

    def _tile(self, parent, n):
        lab, real, tr = config.PORTS[n]
        f = card(parent, cursor="hand2")
        top = ctk.CTkFrame(f, height=3, fg_color=pi.color(n), corner_radius=2)
        top.pack(fill="x", padx=1, pady=(1, 0))
        row = ctk.CTkFrame(f, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=(4, 0))
        ctk.CTkLabel(row, text=n, font=font(15, "bold"), text_color=pi.color(n)).pack(side="left")
        dot = ctk.CTkLabel(row, text="●", font=font(12), text_color="#4b5d7a")
        dot.pack(side="right")
        ctk.CTkLabel(f, text=f"{tr} · port {lab}", font=font(11), text_color=MUTED, anchor="w").pack(
            fill="x", padx=12, pady=(0, 7))
        self.tiles[n] = dot
        for w in [f] + list(f.winfo_children()) + list(row.winfo_children()):
            w.bind("<Button-1>", lambda _e, name=n: self.app.show(name))
        return f

    def update_status(self, running, events):
        for n, dot in self.tiles.items():
            on = n in running
            dot.configure(text_color=GOOD if on else "#4b5d7a")
        counts = Counter(e["direction"] for e in events)
        for key, val in (("servers", len(running)), ("events", len(events)), ("tx", counts["TX"]), ("rx", counts["RX"])):
            self.cards[key].set(val)


# ======================================================================== app
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        pick_fonts()                       # must run after the Tk root exists
        self.title("NetLayer Lab | Application Layer Studio")
        self.geometry("1340x860")
        self.minsize(1120, 720)
        self.configure(fg_color=BG)

        self.servers, self.running = [], set()
        self.busy, self.closing = False, False
        self._srv_lock = threading.Lock()
        self.results = queue.Queue()
        self.events = deque(maxlen=10000)
        self.cursor = 0
        self.pages, self.current, self.nav = {}, None, {}
        try:
            self.store = EventStore()
        except Exception as e:                       # unwritable home directory etc.
            print("analytics store unavailable:", e)
            self.store = None

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self._build_main()
        self.bind("<Control-l>", lambda _e: self.clear_events())
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.show("OVERVIEW")
        self.after(150, self.poll)

    # ------------------------------------------------------------- sidebar
    def _build_sidebar(self):
        side = ctk.CTkFrame(self, width=232, fg_color=SIDE, corner_radius=0)
        side.grid(row=0, column=0, sticky="ns")
        side.grid_propagate(False)
        side.grid_rowconfigure(1, weight=1)
        head = ctk.CTkFrame(side, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=18, pady=(20, 8))
        ctk.CTkLabel(head, text="NETLAYER", font=font(24, "bold"), text_color=ACCENT).pack(anchor="w")
        ctk.CTkLabel(head, text="APPLICATION LAYER STUDIO", font=font(10), text_color=MUTED).pack(anchor="w")
        scroll = ctk.CTkScrollableFrame(side, fg_color="transparent", scrollbar_button_color=CARD_HI)
        scroll.grid(row=1, column=0, sticky="nsew", padx=4)
        self._nav_item(scroll, "OVERVIEW", "Overview", None)
        self._group(scroll, "Classic protocols")
        for n in config.CLASSIC:
            self._nav_item(scroll, n, n, pi.color(n))
        self._group(scroll, "Secure and mail variants")
        for n in config.SECURE:
            self._nav_item(scroll, n, n, pi.color(n))
        self._group(scroll, "Analysis")
        for key, label, *_ in TOOLS:
            self._nav_item(scroll, key, label, None)
        ctk.CTkLabel(side, text="Loopback laboratory\nSynthetic data only", font=font(11),
                     text_color=MUTED, justify="left").grid(row=2, column=0, sticky="w", padx=18, pady=14)

    def _group(self, parent, text):
        ctk.CTkLabel(parent, text=text.upper(), font=font(10, "bold"), text_color="#5d7090").pack(
            anchor="w", padx=14, pady=(14, 2))

    def _nav_item(self, parent, key, label, color):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=6, pady=1)
        dot = None
        if color:
            dot = ctk.CTkLabel(row, text="●", width=18, font=font(10), text_color="#33445f")
            dot.place(x=10, rely=0.5, anchor="w")
        b = ctk.CTkButton(row, text=label, anchor="w", height=32, corner_radius=8, fg_color="transparent",
                          hover_color=CARD, text_color=TEXT, font=font(13), command=lambda k=key: self.show(k))
        b.pack(fill="x")
        b.configure(text=("      " if color else "   ") + label)
        if dot:
            dot.lift()
        self.nav[key] = (b, color, dot)

    # ---------------------------------------------------------------- main
    def _build_main(self):
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=22, pady=(16, 8))
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(1, weight=1)

        head = ctk.CTkFrame(main, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        left = ctk.CTkFrame(head, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True)
        trow = ctk.CTkFrame(left, fg_color="transparent")
        trow.pack(anchor="w")
        self.title_lbl = ctk.CTkLabel(trow, text="", font=font(27, "bold"))
        self.title_lbl.pack(side="left")
        self.badges = ctk.CTkFrame(trow, fg_color="transparent", width=1, height=26)
        self.badges.pack(side="left", padx=14)
        self.sub_lbl = ctk.CTkLabel(left, text="", font=font(13), text_color=MUTED)
        self.sub_lbl.pack(anchor="w")
        right = ctk.CTkFrame(head, fg_color="transparent")
        right.pack(side="right")
        self.srv_pill = ctk.CTkLabel(right, text="", font=font(12, "bold"), fg_color=CARD, corner_radius=14,
                                     height=28, padx=12)
        self.srv_pill.pack(side="left", padx=8)
        ctk.CTkButton(right, text="Start", width=64, height=30, command=self.start_servers).pack(side="left", padx=2)
        ctk.CTkButton(right, text="Stop", width=64, height=30, fg_color=CARD_HI, hover_color=BORDER,
                      command=self.stop_servers).pack(side="left", padx=2)

        self.content = ctk.CTkFrame(main, fg_color="transparent")
        self.content.grid(row=1, column=0, sticky="nsew")
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        bar = ctk.CTkFrame(main, fg_color="transparent")
        bar.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        self.status = ctk.CTkLabel(bar, text="Ready", font=font(12), text_color=MUTED)
        self.status.pack(side="left")
        self.progress = ctk.CTkProgressBar(bar, width=140, height=6, mode="indeterminate")
        self.progress.pack(side="right")
        self.progress.pack_forget()

    # ------------------------------------------------------------ paging
    def _make_page(self, key):
        if key == "OVERVIEW":
            return OverviewPage(self.content, self)
        if key in pi.INFO:
            return ProtocolPage(self.content, self, key)
        return {"TIMELINE": TimelinePage, "OSI": OsiPage, "ANALYTICS": AnalyticsPage,
                "REFERENCE": ReferencePage}[key](self.content, self)

    def show(self, key):
        if self.current:
            self.pages[self.current].grid_remove()
        if key not in self.pages:
            self.pages[key] = self._make_page(key)
        page = self.pages[key]
        page.grid(row=0, column=0, sticky="nsew")
        self.current = key
        for k, (b, color, dot) in self.nav.items():
            b.configure(fg_color=CARD_HI if k == key else "transparent")
        self._set_header(key)
        log = getattr(page, "log", None)
        if log:
            log.redraw()
        if key == "ANALYTICS":
            page.refresh()
        if key == "TIMELINE":
            page.redraw()
        self.update_idletasks()

    def _set_header(self, key):
        for w in self.badges.winfo_children():
            w.destroy()
        if key == "OVERVIEW":
            self.title_lbl.configure(text="Overview")
            self.sub_lbl.configure(text="Twelve application-layer protocols on real sockets — one laboratory, one window.")
        elif key in pi.INFO:
            full, purpose, rfc, *_ = pi.INFO[key]
            lab, real, tr = config.PORTS[key]
            self.title_lbl.configure(text=key, text_color=pi.color(key))
            self.sub_lbl.configure(text=f"{full}  —  {purpose}")
            for t, c in ((tr, ACCENT), (f"lab port {lab}", TEXT), (f"standard {real}", MUTED), (rfc, MUTED)):
                badge(self.badges, t, c).pack(side="left", padx=3)
        else:
            title, sub = TOOL_INFO[key]
            self.title_lbl.configure(text=title, text_color=TEXT)
            self.sub_lbl.configure(text=sub)
        if key in ("OVERVIEW",) or key in TOOL_INFO:
            self.title_lbl.configure(text_color=TEXT)

    # --------------------------------------------------------- background work
    def task(self, fn, on_done=None, on_error=None):
        """Run fn() in a worker thread; deliver the outcome on the Tk thread."""
        if self.busy:
            return
        self.busy = True
        self.status.configure(text="Working…", text_color=WARN)
        self.progress.pack(side="right")
        self.progress.start()

        def work():
            try:
                self.results.put(("ok", on_done, fn()))
            except Exception as e:                          # shown to the user, not swallowed
                self.results.put(("err", on_error, f"{type(e).__name__}: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def ensure_servers(self):
        with self._srv_lock:
            if self.servers:
                return
            common.ensure_dirs()
            self.servers = run_all.start_servers()
            self.results.put(("servers", None, {s.proto for s in self.servers}))

    def start_servers(self):
        self.task(self.ensure_servers, None, self._error_box)

    def stop_servers(self):
        def stop():
            with self._srv_lock:
                for s in reversed(self.servers):
                    s.stop()
                self.servers = []
                self.results.put(("servers", None, set()))
        self.task(stop, None, self._error_box)

    def run_demos(self, name):
        wanted = [(n, f) for n, f in run_all.DEMOS if name == "ALL" or n == name or (name == "FTP" and n == "FTPBAD")]

        def work():
            self.ensure_servers()
            for n, fn in wanted:
                proto = "FTP" if n == "FTPBAD" else n
                common.log(proto, "**", f"GUI demo started: {n}")
                try:
                    fn()
                except Exception as e:
                    common.log(proto, "**", f"demo failed: {e!r}")
                time.sleep(0.15)
            return len(wanted)

        self.task(work, lambda n: self.status.configure(text=f"{n} demonstration(s) finished", text_color=GOOD),
                  self._error_box)

    def _error_box(self, msg):
        messagebox.showerror("Operation failed", msg)

    def clear_events(self):
        self.events.clear()
        log = getattr(self.pages.get(self.current), "log", None)
        if log:
            log.redraw()
        self._update_status()

    # ------------------------------------------------------------- polling
    def poll(self):
        if self.closing:
            return
        try:
            while True:
                kind, cb, value = self.results.get_nowait()
                if kind == "servers":
                    self.running = value
                    continue
                self.busy = False
                self.progress.stop()
                self.progress.pack_forget()
                if kind == "ok":
                    self.status.configure(text="Ready", text_color=MUTED)
                    if cb:
                        cb(value)
                else:
                    self.status.configure(text="Failed", text_color=BAD)
                    if cb:
                        cb(value)
        except queue.Empty:
            pass

        new = common.get_events(after_id=self.cursor)
        if new:
            self.cursor = new[-1]["id"]
            self.events.extend(new)
            if self.store:
                try:
                    self.store.add(new)
                except Exception:
                    pass
            log = getattr(self.pages.get(self.current), "log", None)
            if log:
                log.append(new)
        self._update_status()
        if self.current == "TIMELINE":
            self.pages["TIMELINE"].tick()
        self.after(150, self.poll)

    def flush_store(self):
        pass                                   # events are stored on every poll

    def _update_status(self):
        n = len(self.running)
        self.srv_pill.configure(text=f"●  {n} servers running" if n else "○  servers stopped",
                                text_color=GOOD if n else MUTED)
        ov = self.pages.get("OVERVIEW")
        if ov:
            ov.update_status(self.running, self.events)
        for key, (b, color, dot) in self.nav.items():
            if dot:
                dot.configure(text_color=color if key in self.running else "#33445f")

    def close(self):
        if self.busy and not messagebox.askyesno("Operation running", "A network operation is still running. Quit anyway?"):
            return
        self.closing = True
        for s in reversed(self.servers):
            try:
                s.stop()
            except Exception:
                pass
        if self.store:
            self.store.close()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
