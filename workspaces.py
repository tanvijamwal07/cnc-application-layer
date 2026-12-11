"""
workspaces.py - one interactive page per protocol, driven by a small
declarative specification (fields, example presets, the function to call).

Adding a protocol to the GUI means adding one WorkspaceSpec; the form, the
background worker, the result viewer and the live log come for free.
"""
import time
import tkinter as tk
from dataclasses import dataclass, field
from tkinter import filedialog

import customtkinter as ctk

import config
import interactive_clients as ic
import protocol_info as pi
import run_all
from gui_theme import *
from gui_widgets import LogView


@dataclass
class Field:
    key: str
    label: str
    kind: str = "entry"          # entry | password | choice | text
    default: str = ""
    options: tuple = ()
    height: int = 70             # for kind == "text"


@dataclass
class WorkspaceSpec:
    fields: list
    run: callable
    button: str = "Send"
    presets: list = field(default_factory=list)       # [(label, {key: value})]
    prepare: callable = None                          # (values) -> values | None
    hint: str = ""


# ------------------------------------------------------------ file dialogs
def _ftp_prepare(values):
    action, remote = values["action"], values.get("remote", "")
    values["local"] = ""
    if action == "Upload":
        values["local"] = filedialog.askopenfilename(title="Choose a file to upload")
    elif action == "Download":
        values["local"] = filedialog.asksaveasfilename(title="Save the downloaded file as",
                                                        initialfile=remote or "download.bin")
    if action != "List" and not values["local"]:
        return None
    return values


def _http_run(fn):
    return lambda v: fn(v["method"], v["path"], v["body"] if v["method"] == "POST" else "")


HTTP_FIELDS = [
    Field("method", "Method", "choice", "GET", ("GET", "HEAD", "POST")),
    Field("path", "Path", "entry", "/index.html"),
    Field("body", "POST body (key=value&key=value)", "text", "name=Harsh&roll=24bcs026", height=56),
]
HTTP_PRESETS = [
    ("GET index", {"method": "GET", "path": "/index.html"}),
    ("404 page", {"method": "GET", "path": "/missing.html"}),
    ("HEAD only", {"method": "HEAD", "path": "/index.html"}),
    ("POST form", {"method": "POST", "path": "/submit", "body": "name=Harsh&roll=24bcs026"}),
    ("Traversal → 403", {"method": "GET", "path": "/..%2f..%2fconfig.py"}),
]

SPECS = {
    "HTTP": WorkspaceSpec(HTTP_FIELDS, _http_run(ic.http_request), "Send request", HTTP_PRESETS,
                          hint="Hand-written HTTP/1.1 server on a raw socket."),
    "HTTPS": WorkspaceSpec(HTTP_FIELDS, _http_run(ic.https_request), "Send over TLS", HTTP_PRESETS,
                           hint="Same HTTP code, wrapped in TLS. The lab certificate is verified, not ignored."),
    "DNS": WorkspaceSpec(
        [Field("kind", "Record type", "choice", "A", ("A", "CNAME")),
         Field("name", "Domain name", "entry", "www.cnclab.local")],
        lambda v: ic.dns_lookup(v["name"], v["kind"]), "Resolve",
        [("www (A)", {"kind": "A", "name": "www.cnclab.local"}),
         ("smvdu (A)", {"kind": "A", "name": "smvdu.cnclab.local"}),
         ("web → CNAME", {"kind": "A", "name": "web.cnclab.local"}),
         ("Unknown → NXDOMAIN", {"kind": "A", "name": "nosuchhost.cnclab.local"})],
        hint="Binary UDP messages; the hex dump at the end of the result is the real response."),
    "FTP": WorkspaceSpec(
        [Field("user", "Username", "entry", "student"), Field("pw", "Password", "password", "cnc2026"),
         Field("mode", "Data mode", "choice", "Passive", ("Passive", "Active")),
         Field("action", "Operation", "choice", "List", ("List", "Upload", "Download")),
         Field("remote", "Remote filename", "entry", "readme.txt")],
        lambda v: ic.ftp_operation(v["action"], v["user"], v["pw"], v["mode"], v["remote"], v["local"]),
        "Execute", [("List files", {"action": "List"}),
                    ("Download readme.txt", {"action": "Download", "remote": "readme.txt"}),
                    ("Active-mode list", {"action": "List", "mode": "Active"}),
                    ("Wrong password", {"pw": "wrong", "action": "List"})],
        prepare=_ftp_prepare, hint="Two TCP connections: commands on 2121, file bytes on a separate data connection."),
    "FTPS": WorkspaceSpec(
        [Field("user", "Username", "entry", "student"), Field("pw", "Password", "password", "cnc2026"),
         Field("action", "Operation", "choice", "List", ("List", "Upload", "Download")),
         Field("remote", "Remote filename", "entry", "readme.txt")],
        lambda v: ic.ftps_operation(v["action"], v["user"], v["pw"], v["remote"], v["local"]),
        "Execute securely", [("List files", {"action": "List"}),
                             ("Download readme.txt", {"action": "Download", "remote": "readme.txt"})],
        prepare=_ftp_prepare, hint="AUTH TLS upgrades the control connection; PROT P encrypts every data transfer."),
    "SMTP": WorkspaceSpec(
        [Field("sender", "Sender", "entry", "user1@cnclab.local"),
         Field("rcpt", "Recipient", "entry", "user2@cnclab.local"),
         Field("subject", "Subject", "entry", "NetLayer test"),
         Field("body", "Message", "text", "Hello from NetLayer Lab", height=70)],
        lambda v: ic.smtp_send(v["sender"], v["rcpt"], v["subject"], v["body"]), "Send email",
        [("user1 → user2", {"sender": "user1@cnclab.local", "rcpt": "user2@cnclab.local"}),
         ("user2 → user1", {"sender": "user2@cnclab.local", "rcpt": "user1@cnclab.local"})],
        hint="Messages are delivered to maildir/<user>/ and can then be read over POP3, IMAP or IMAPS."),
    "POP3": WorkspaceSpec(
        [Field("user", "Username", "entry", "user2"), Field("pw", "Password", "password", "1234"),
         Field("action", "Operation", "choice", "List", ("List", "Retrieve")),
         Field("number", "Message number", "entry", "1")],
        lambda v: ic.pop3_operation(v["action"], v["user"], v["pw"], v["number"]), "Execute",
        [("List mailbox", {"action": "List"}), ("Retrieve #1", {"action": "Retrieve", "number": "1"}),
         ("Wrong password", {"pw": "bad"})],
        hint="Pull-style retrieval with three session states: AUTHORIZATION, TRANSACTION, UPDATE."),
    "IMAP": WorkspaceSpec(
        [Field("user", "Username", "entry", "user2"), Field("pw", "Password", "password", "1234"),
         Field("action", "Operation", "choice", "List", ("List", "Fetch")),
         Field("number", "Message number", "entry", "1")],
        lambda v: ic.imap_operation(v["action"], v["user"], v["pw"], v["number"], tls=False), "Execute",
        [("List INBOX", {"action": "List"}), ("Fetch #1", {"action": "Fetch", "number": "1"})],
        hint="Read-only IMAP subset: the mail stays on the server."),
    "IMAPS": WorkspaceSpec(
        [Field("user", "Username", "entry", "user2"), Field("pw", "Password", "password", "1234"),
         Field("action", "Operation", "choice", "List", ("List", "Fetch")),
         Field("number", "Message number", "entry", "1")],
        lambda v: ic.imap_operation(v["action"], v["user"], v["pw"], v["number"], tls=True), "Execute securely",
        [("List INBOX", {"action": "List"}), ("Fetch #1", {"action": "Fetch", "number": "1"})],
        hint="Implicit TLS: the handshake happens before the first IMAP byte."),
    "TELNET": WorkspaceSpec(
        [Field("user", "Username", "entry", "admin"), Field("pw", "Password", "password", "cisco123"),
         Field("cmds", "Commands (one per line, max 12)", "text", "show ip interface brief\nenable\nshow run", height=80)],
        lambda v: ic.telnet_commands(v["user"], v["pw"], v["cmds"]), "Run commands",
        [("Interfaces", {"cmds": "show ip interface brief"}), ("Routing table", {"cmds": "show ip route"}),
         ("Enable + config", {"cmds": "enable\nshow run"}), ("Ping", {"cmds": "ping 192.168.2.254"})],
        hint="Plaintext NVT with option negotiation. The router is simulated; the host is never touched."),
    "SSH": WorkspaceSpec(
        [Field("user", "Username", "entry", "admin"), Field("pw", "Password", "password", "cisco123"),
         Field("cmd", "Command", "entry", "show ip route")],
        lambda v: ic.ssh_command(v["user"], v["pw"], v["cmd"]), "Run over SSH",
        [("show version", {"cmd": "show version"}), ("show ip route", {"cmd": "show ip route"}),
         ("show running-config", {"cmd": "show running-config"}), ("Unknown command", {"cmd": "format c:"})],
        hint="Paramiko provides the encrypted transport; the server host key is pinned by the client."),
    "DHCP": WorkspaceSpec(
        [Field("mac", "MAC address", "entry", "00:1a:2b:3c:4d:60"), Field("host", "Hostname", "entry", "PC2"),
         Field("action", "Operation", "choice", "Obtain", ("Obtain", "Release")),
         Field("ip", "IP to release", "entry", "192.168.50.100")],
        lambda v: ic.dhcp_operation(v["action"], v["mac"], v["host"], v["ip"]), "Execute DHCP",
        [("Obtain lease (DORA)", {"action": "Obtain"}), ("Release", {"action": "Release"})],
        hint="Discover → Offer → Request → Acknowledge, carried in UDP datagrams on loopback."),
}


# ==================================================================== page
class ProtocolPage(ctk.CTkFrame):
    def __init__(self, parent, app, name):
        super().__init__(parent, fg_color="transparent")
        self.app, self.name, self.spec = app, name, SPECS[name]
        self.widgets, self.getters = {}, {}
        self.grid_columnconfigure(0, weight=5, uniform="c")
        self.grid_columnconfigure(1, weight=6, uniform="c")
        self.grid_rowconfigure(1, weight=3)
        self.grid_rowconfigure(2, weight=2)
        self._build_presets()
        self._build_form()
        self._build_result()
        self.log = LogView(self, app, protocol=name, height=130)
        self.log.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(10, 0))

    # ---------------------------------------------------------- presets row
    def _build_presets(self):
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        ctk.CTkLabel(bar, text="TRY AN EXAMPLE", font=font(11, "bold"), text_color=MUTED).pack(side="left", padx=(2, 10))
        for label, values in self.spec.presets:
            ctk.CTkButton(bar, text=label, height=28, width=10, font=font(12), fg_color=CARD_HI,
                          hover_color=BORDER, corner_radius=14,
                          command=lambda v=values: self.apply(v)).pack(side="left", padx=3)

    def apply(self, values):
        for k, v in values.items():
            if k in self.setters:
                self.setters[k](v)

    # ---------------------------------------------------------------- form
    def _build_form(self):
        outer = card(self)
        outer.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        ctk.CTkLabel(outer, text="Request", font=font(15, "bold")).pack(anchor="w", padx=16, pady=(12, 0))
        ctk.CTkLabel(outer, text=self.spec.hint, font=font(12), text_color=MUTED, wraplength=380,
                     justify="left").pack(anchor="w", padx=16, pady=(0, 6))
        body = ctk.CTkScrollableFrame(outer, fg_color="transparent", height=120)
        body.pack(fill="both", expand=True, padx=6)
        body.grid_columnconfigure((0, 1), weight=1, uniform="f")
        self.setters = {}
        col, row = 0, 0
        for f in self.spec.fields:
            span2 = f.kind == "text"
            if span2 and col == 1:
                col, row = 0, row + 1
            cell = ctk.CTkFrame(body, fg_color="transparent")
            cell.grid(row=row, column=0 if span2 else col, columnspan=2 if span2 else 1,
                      sticky="ew", padx=6, pady=3)
            ctk.CTkLabel(cell, text=f.label, font=font(12), text_color=MUTED).pack(anchor="w")
            self._make_input(cell, f)
            if span2:
                col, row = 0, row + 1
            else:
                col += 1
                if col == 2:
                    col, row = 0, row + 1
        btns = ctk.CTkFrame(outer, fg_color="transparent")
        btns.pack(fill="x", padx=16, pady=(4, 14))
        self.run_btn = ctk.CTkButton(btns, text=self.spec.button, height=34, font=font(13, "bold"),
                                     command=self.execute)
        self.run_btn.pack(side="left")
        has_demo = any(n == self.name or (n == "FTPBAD" and self.name == "FTP") for n, _ in run_all.DEMOS)
        if has_demo:
            self.demo_btn = ctk.CTkButton(btns, text="Run built-in demo", height=34, fg_color=CARD_HI,
                                          hover_color=BORDER, command=lambda: app_demo(self.app, self.name))
            self.demo_btn.pack(side="left", padx=8)

    def _make_input(self, cell, f):
        if f.kind in ("entry", "password"):
            e = ctk.CTkEntry(cell, show="•" if f.kind == "password" else "", height=32)
            e.pack(fill="x"); e.insert(0, f.default)
            self.getters[f.key] = e.get
            self.setters[f.key] = lambda v, e=e: (e.delete(0, "end"), e.insert(0, v))
            e.bind("<Return>", lambda _e: self.execute())
        elif f.kind == "choice":
            var = tk.StringVar(value=f.default)
            if len(f.options) <= 3:
                w = ctk.CTkSegmentedButton(cell, values=list(f.options), variable=var, height=30)
            else:
                w = ctk.CTkOptionMenu(cell, values=list(f.options), variable=var, height=30)
            w.pack(fill="x")
            self.getters[f.key] = var.get
            self.setters[f.key] = var.set
        else:
            t = ctk.CTkTextbox(cell, height=f.height, font=font(12, mono=True), border_width=1,
                               border_color=BORDER, fg_color=LOGBG)
            t.pack(fill="x"); t.insert("1.0", f.default)
            self.getters[f.key] = lambda t=t: t.get("1.0", "end-1c")
            self.setters[f.key] = lambda v, t=t: (t.delete("1.0", "end"), t.insert("1.0", v))

    # -------------------------------------------------------------- result
    def _build_result(self):
        outer = card(self)
        outer.grid(row=1, column=1, sticky="nsew", padx=(6, 0))
        head = ctk.CTkFrame(outer, fg_color="transparent")
        head.pack(fill="x", padx=16, pady=(12, 6))
        ctk.CTkLabel(head, text="Response", font=font(15, "bold")).pack(side="left")
        ctk.CTkButton(head, text="Copy", width=56, height=24, fg_color=CARD_HI, hover_color=BORDER,
                      command=self.copy).pack(side="right")
        self.timing = ctk.CTkLabel(head, text="", font=font(12), text_color=MUTED)
        self.timing.pack(side="right", padx=10)
        self.status = badge(head, "READY", MUTED)
        self.status.pack(side="right")
        self.result = ctk.CTkTextbox(outer, fg_color=LOGBG, font=font(12, mono=True), wrap="word",
                                     corner_radius=8, border_width=0)
        self.result.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.result.insert("1.0", "Choose an example or press the button.\n\nThe result of the real socket exchange appears here, "
                                  "and every protocol line is logged below.")
        self.result.configure(state="disabled")

    def _show(self, text, label, color, ms=None):
        self.status.configure(text=f" {label} ", text_color=color)
        self.timing.configure(text="" if ms is None else f"{ms:.0f} ms")
        self.result.configure(state="normal")
        self.result.delete("1.0", "end")
        self.result.insert("1.0", text.replace("\r", ""))
        self.result.configure(state="disabled")

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.result.get("1.0", "end-1c"))

    # ------------------------------------------------------------- execute
    def execute(self):
        if self.app.busy:
            return
        values = {k: g() for k, g in self.getters.items()}
        if self.spec.prepare:
            values = self.spec.prepare(values)
            if values is None:
                return
        self._show("Working…", "RUNNING", WARN)
        spec, app = self.spec, self.app

        def work():
            t0 = time.monotonic()
            app.ensure_servers()
            out = spec.run(values)
            return out, (time.monotonic() - t0) * 1000

        def done(res):
            out, ms = res
            self._show(out, "OK", GOOD, ms)

        def failed(msg):
            self._show(msg, "ERROR", BAD)

        app.task(work, done, failed)


def app_demo(app, name):
    app.run_demos(name)
