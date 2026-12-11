"""
mail_ssh_lab.py - SSH, IMAP and IMAPS.

SSH   (RFC 4251)   encrypted remote session.  The SSH *transport* (key
                   exchange, host authentication, encryption, MAC) is
                   provided by Paramiko; the command set behind it is the
                   same SIMULATED router CLI used by the Telnet server.  No
                   command is ever passed to the host operating system.

IMAP  (RFC 3501)   a READ-ONLY subset of IMAP4rev1.  Unlike POP3, which
                   downloads and (optionally) deletes, IMAP keeps the mail on
                   the server and lets the client look at it in place.  The
                   mailboxes are the .eml files delivered by the SMTP server,
                   so SMTP -> POP3 and SMTP -> IMAP both read the same data.

IMAPS (RFC 8314)   the same IMAP server, but TLS is negotiated *immediately*
                   after the TCP connection (implicit TLS) on port 993.
"""

import logging
import os
import re
import socket
import threading
import time

import config
from common import TCPServer, log, recv_line
import telnet_server as ts

# Paramiko reports an abrupt TCP close by the client as an ERROR-level log record
# ("Socket exception: Connection reset by peer" / WinError 10053).  After the
# command has completed and the exit status has been delivered that is an
# expected end of session, so the library's own logger is kept quiet.
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

HOST_KEY_FILE = os.path.join(config.CERTDIR, "ssh_host_rsa.pem")
USERS = config.CLI_USERS


# ======================================================================= SSH
def ensure_host_key():
    import paramiko
    os.makedirs(config.CERTDIR, exist_ok=True)
    if not os.path.exists(HOST_KEY_FILE):
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(HOST_KEY_FILE)
    return paramiko.RSAKey(filename=HOST_KEY_FILE)


def run_router_command(cmd):
    """Return (output, exit_status) for the fixed, simulated command table."""
    cmd = " ".join(cmd.strip().split())
    table = {
        "show version": ts.VERSION,
        "show ip interface brief": ts.IP_INT_BRIEF,
        "show ip int brief": ts.IP_INT_BRIEF,
        "show ip route": ts.IP_ROUTE,
        "show running-config": ts.RUNNING_CONFIG,
        "show run": ts.RUNNING_CONFIG,
        "help": ts.HELP,
        "?": ts.HELP,
    }
    if cmd in table:
        return table[cmd], 0
    if cmd.startswith("ping ") and re.fullmatch(r"ping [0-9.]{7,15}", cmd):
        return ("Sending 5, 100-byte ICMP Echos to %s (simulated):\n!!!!!\n"
                "Success rate is 100 percent (5/5)" % cmd.split()[1]), 0
    return f"% Unknown command: '{cmd}'   (type 'help' for the list)", 1


class SSHServer(TCPServer):
    proto = "SSH"

    def start(self):
        self.host_key = ensure_host_key()
        super().start()

    def handle(self, conn, addr):
        import paramiko

        class Interface(paramiko.ServerInterface):
            def __init__(self):
                self.event = threading.Event()
                self.command = None
                self.user = None

            def get_allowed_auths(self, username):
                return "password"

            def check_auth_password(self, username, password):
                if USERS.get(username) == password:
                    self.user = username
                    log("SSH", "**", f"user '{username}' authenticated (password)")
                    return paramiko.AUTH_SUCCESSFUL
                log("SSH", "**", f"authentication failed for '{username}'")
                return paramiko.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                return (paramiko.OPEN_SUCCEEDED if kind == "session"
                        else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

            def check_channel_exec_request(self, channel, command):
                self.command = command.decode("utf-8", "replace")
                self.event.set()
                return True

        transport = paramiko.Transport(conn)
        transport.add_server_key(self.host_key)
        iface = Interface()
        try:
            transport.start_server(server=iface)
            chan = transport.accept(15)
            if chan is None:
                log("SSH", "**", "no session channel opened")
                return
            log("SSH", "**", f"key exchange complete, cipher {transport.local_cipher}, "
                             f"MAC {transport.local_mac}")
            if not iface.event.wait(10):
                log("SSH", "**", "no command received")
                return
            log("SSH", "RX", iface.command)
            output, status = run_router_command(iface.command)
            chan.sendall((output.replace("\n", "\r\n") + "\r\n").encode())
            log("SSH", "TX", f"<{len(output)} bytes of encrypted command output>, exit status {status}")
            chan.send_exit_status(status)
            chan.close()
            transport.join(2)
        finally:
            transport.close()


# ======================================================================= IMAP
def _mailbox(user):
    box = os.path.join(config.MAILDIR, user)
    if not os.path.isdir(box):
        return []
    out = []
    for name in sorted(os.listdir(box)):
        if name.endswith(".eml"):
            with open(os.path.join(box, name), "rb") as f:
                out.append(f.read())
    return out


def _split(msg):
    head, sep, body = msg.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = msg.partition(b"\n\n")
    return head + b"\r\n\r\n", body


class IMAPServer(TCPServer):
    """Read-only IMAP4rev1 subset: CAPABILITY LOGIN LIST SELECT/EXAMINE
    SEARCH FETCH STATUS NOOP CLOSE LOGOUT.  Anything that would change the
    mailbox (STORE, EXPUNGE, APPEND, DELETE ...) is refused."""
    proto = "IMAP"

    def reply(self, conn, text):
        conn.sendall(text.encode("utf-8", "replace") + b"\r\n")
        log(self.proto, "TX", text)

    def handle(self, conn, addr):
        user, msgs, selected = None, [], False
        self.reply(conn, "* OK [CAPABILITY IMAP4rev1] CNC-AppLayer IMAP server ready")
        while True:
            line = recv_line(conn)
            if not line:
                break
            tag, _, rest = line.partition(" ")
            cmd, _, arg = rest.partition(" ")
            cmd, arg = cmd.upper(), arg.strip()
            shown = f"{tag} LOGIN {arg.split(' ')[0]} ********" if cmd == "LOGIN" else line
            log(self.proto, "RX", shown)

            if cmd == "CAPABILITY":
                self.reply(conn, "* CAPABILITY IMAP4rev1")
                self.reply(conn, f"{tag} OK CAPABILITY completed")
            elif cmd == "NOOP":
                self.reply(conn, f"{tag} OK NOOP completed")
            elif cmd == "LOGIN":
                parts = [p.strip('"') for p in arg.split(" ", 1)]
                if len(parts) == 2 and config.MAIL_USERS.get(parts[0]) == parts[1]:
                    user = parts[0]
                    self.reply(conn, f"{tag} OK LOGIN completed")
                else:
                    self.reply(conn, f"{tag} NO [AUTHENTICATIONFAILED] invalid credentials")
            elif cmd == "LOGOUT":
                self.reply(conn, "* BYE CNC-AppLayer IMAP server signing off")
                self.reply(conn, f"{tag} OK LOGOUT completed")
                break
            elif user is None:
                self.reply(conn, f"{tag} NO authenticate first")
            elif cmd == "LIST":
                self.reply(conn, '* LIST (\\HasNoChildren) "/" "INBOX"')
                self.reply(conn, f"{tag} OK LIST completed")
            elif cmd in ("SELECT", "EXAMINE"):
                msgs = _mailbox(user)
                selected = True
                self.reply(conn, f"* {len(msgs)} EXISTS")
                self.reply(conn, "* 0 RECENT")
                self.reply(conn, "* FLAGS (\\Seen)")
                self.reply(conn, "* OK [PERMANENTFLAGS ()] read-only mailbox")
                self.reply(conn, f"{tag} OK [READ-ONLY] {cmd} completed")
            elif cmd == "STATUS":
                self.reply(conn, f'* STATUS "INBOX" (MESSAGES {len(_mailbox(user))})')
                self.reply(conn, f"{tag} OK STATUS completed")
            elif not selected and cmd in ("SEARCH", "FETCH", "CLOSE"):
                self.reply(conn, f"{tag} NO select a mailbox first")
            elif cmd == "SEARCH":
                nums = " ".join(str(i) for i in range(1, len(msgs) + 1))
                self.reply(conn, ("* SEARCH " + nums).rstrip())
                self.reply(conn, f"{tag} OK SEARCH completed")
            elif cmd == "FETCH":
                self.fetch(conn, tag, arg, msgs)
            elif cmd == "CLOSE":
                selected = False
                self.reply(conn, f"{tag} OK CLOSE completed")
            elif cmd in ("STORE", "EXPUNGE", "APPEND", "DELETE", "CREATE",
                         "RENAME", "COPY"):
                self.reply(conn, f"{tag} NO [READONLY] this server is read-only")
            else:
                self.reply(conn, f"{tag} BAD command not recognised")

    def fetch(self, conn, tag, arg, msgs):
        m = re.match(r"(\d+)\s+\(?(.*?)\)?$", arg)
        if not m or not 1 <= int(m.group(1)) <= len(msgs):
            return self.reply(conn, f"{tag} NO no such message")
        n, items = int(m.group(1)), m.group(2).upper()
        raw = msgs[n - 1]
        head, body = _split(raw)
        parts = []
        if "FLAGS" in items:
            parts.append(b"FLAGS ()")
        if "RFC822.SIZE" in items:
            parts.append(b"RFC822.SIZE %d" % len(raw))
        for key, data in (("BODY[HEADER]", head), ("BODY[TEXT]", body)):
            if key in items or key.replace("BODY", "BODY.PEEK") in items:
                parts.append(key.encode() + b" {%d}\r\n" % len(data) + data)
        if re.search(r"(RFC822(?![.\w])|BODY\[\]|BODY\.PEEK\[\])", items):
            parts.append(b"RFC822 {%d}\r\n" % len(raw) + raw)
        if not parts:
            return self.reply(conn, f"{tag} BAD unsupported FETCH item")
        conn.sendall(b"* %d FETCH (" % n + b" ".join(parts) + b")\r\n")
        log(self.proto, "TX", f"* {n} FETCH ({len(raw)} byte message)")
        self.reply(conn, f"{tag} OK FETCH completed")


class IMAPSServer(IMAPServer):
    """IMAP with implicit TLS (RFC 8314): TLS first, then the IMAP greeting."""
    proto = "IMAPS"

    def start(self):
        import secure_lab
        self.ctx = secure_lab.server_context()
        super().start()

    def _safe_handle(self, conn, addr):
        import ssl
        try:
            conn = self.ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError) as e:
            log(self.proto, "**", f"TLS handshake failed: {getattr(e, 'reason', None) or e}")
            try: conn.close()
            except OSError: pass
            return
        log(self.proto, "**", f"TLS established: {conn.version()} / {conn.cipher()[0]}")
        super()._safe_handle(conn, addr)


if __name__ == "__main__":
    import sys
    name = (sys.argv[1] if len(sys.argv) > 1 else "ssh").lower()
    {"ssh": SSHServer, "imap": IMAPServer, "imaps": IMAPSServer}[name]().serve_forever()
