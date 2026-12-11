"""Shared look and small reusable widgets for the NetLayer Lab desktop GUI."""
import tkinter as tk
import customtkinter as ctk

BG      = "#0a1020"
SIDE    = "#0e1729"
PANEL   = "#111b30"
CARD    = "#16233b"
CARD_HI = "#1d2f4d"
BORDER  = "#26395a"
TEXT    = "#e8eef8"
MUTED   = "#8fa3c0"
ACCENT  = "#38bdf8"
GOOD    = "#34d399"
WARN    = "#fbbf24"
BAD     = "#f87171"
LOGBG   = "#070d1a"

UI   = "Segoe UI"       # replaced by the best installed family in pick_fonts()
MONO = "Consolas"

_UI_CHOICES = ("Segoe UI", "SF Pro Text", "Helvetica Neue", "Inter", "Roboto", "Ubuntu", "DejaVu Sans",
               "Liberation Sans", "Arial")
_MONO_CHOICES = ("Cascadia Mono", "Consolas", "SF Mono", "Menlo", "DejaVu Sans Mono", "Liberation Mono",
                 "Ubuntu Mono", "Courier New")


def pick_fonts():
    """Choose the best installed UI and monospace family (needs a Tk root)."""
    global UI, MONO
    from tkinter import font as tkfont
    have = {f.lower(): f for f in tkfont.families()}
    UI = next((have[c.lower()] for c in _UI_CHOICES if c.lower() in have), UI)
    MONO = next((have[c.lower()] for c in _MONO_CHOICES if c.lower() in have), MONO)


def font(size=13, weight="normal", mono=False):
    return ctk.CTkFont(family=MONO if mono else UI, size=size, weight=weight)


def card(parent, **kw):
    kw.setdefault("fg_color", CARD)
    kw.setdefault("corner_radius", 10)
    kw.setdefault("border_width", 1)
    kw.setdefault("border_color", BORDER)
    return ctk.CTkFrame(parent, **kw)


def badge(parent, text, color=ACCENT, fg=None):
    return ctk.CTkLabel(parent, text=f" {text} ", font=font(11, "bold"), text_color=color,
                        fg_color=fg or CARD_HI, corner_radius=6, height=22)


def section_title(parent, text):
    return ctk.CTkLabel(parent, text=text.upper(), font=font(11, "bold"), text_color=MUTED)


class StatCard(ctk.CTkFrame):
    def __init__(self, parent, label, color=ACCENT):
        super().__init__(parent, fg_color=CARD, corner_radius=10, border_width=1, border_color=BORDER)
        self.value = ctk.CTkLabel(self, text="0", font=font(24, "bold"), text_color=color)
        self.value.pack(anchor="w", padx=14, pady=(6, 0))
        ctk.CTkLabel(self, text=label, font=font(12), text_color=MUTED).pack(anchor="w", padx=14, pady=(0, 7))

    def set(self, v):
        self.value.configure(text=str(v))


def style_treeview():
    """Dark ttk.Treeview style (CustomTkinter has no table widget)."""
    from tkinter import ttk
    st = ttk.Style()
    try:
        st.theme_use("clam")
    except tk.TclError:
        pass
    st.configure("Lab.Treeview", background=LOGBG, fieldbackground=LOGBG, foreground=TEXT,
                 rowheight=26, borderwidth=0, font=(UI, 10))
    st.configure("Lab.Treeview.Heading", background=CARD_HI, foreground=TEXT, relief="flat",
                 font=(UI, 10, "bold"), padding=6)
    st.map("Lab.Treeview", background=[("selected", "#1e4e79")], foreground=[("selected", "#ffffff")])
    st.map("Lab.Treeview.Heading", background=[("active", BORDER)])
    st.configure("Lab.Vertical.TScrollbar", background=CARD_HI, troughcolor=LOGBG, bordercolor=LOGBG,
                 arrowcolor=MUTED)


def make_tree(parent, columns, widths, height=10):
    """Treeview + scrollbar in a frame.  Returns (frame, tree)."""
    from tkinter import ttk
    style_treeview()
    frame = ctk.CTkFrame(parent, fg_color=LOGBG, corner_radius=8)
    tree = ttk.Treeview(frame, columns=columns, show="headings", style="Lab.Treeview", height=height)
    for c, w in zip(columns, widths):
        tree.heading(c, text=c)
        tree.column(c, width=w, anchor="w", stretch=True)
    sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview, style="Lab.Vertical.TScrollbar")
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True, padx=(4, 0), pady=4)
    sb.pack(side="right", fill="y", pady=4)
    return frame, tree
