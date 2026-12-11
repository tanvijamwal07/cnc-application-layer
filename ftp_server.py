"""
FTP server (RFC 959) - the classic TWO-CONNECTION protocol.

  * control connection : commands and 3-digit replies, stays open
  * data connection    : opened per transfer, carries only file bytes

BOTH data-transfer modes are implemented:

  * PASSIVE (PASV) - the server opens a listening socket on an ephemeral port
    and tells the client where to connect.  Used by clients behind NAT.
  * ACTIVE  (PORT) - the client opens the listening socket and the server
    connects out to it.  This is the original RFC 959 behaviour and is what
    the Windows ftp.exe client uses by default.

Commands: USER PASS SYST FEAT OPTS TYPE PWD CWD PASV PORT LIST NLST RETR
          STOR SIZE DELE NOOP QUIT
"""

import os, socket, ssl, threading
import config
from common import TCPServer, log, recv_line, send_line


class FTPServer(TCPServer):
    proto = "FTP"
    #: set by FTPSServer: a ssl.SSLContext enabling AUTH TLS (RFC 4217)
    tls_context = None
    #: FTPS refuses USER/PASS and data transfers until TLS is in force
    require_tls = False

    def handle(self, conn, addr):
        # Per-session holder (NOT an attribute of self: sessions run concurrently).
        # After AUTH TLS the control channel is a wrapped socket that must be closed too.
        holder = {"conn": conn}
        try:
            self._session(conn, addr, holder)
        finally:
            if holder["conn"] is not conn:
                try: holder["conn"].close()
                except OSError: pass

    def _session(self, conn, addr, holder):
        state = {"user": None, "auth": False, "cwd": "/", "type": "A",
                 "pbsz": False, "prot": "C",
                 "data_sock": None,     # passive: our listening socket
                 "data_addr": None}     # active: where to connect out to
        send_line(conn, self.proto, "220 CNC Application Layer FTP service ready")

        while True:
            line = recv_line(conn)
            if not line:
                break
            log(self.proto, "RX", line if not line.upper().startswith("PASS")
                else "PASS ********")
            cmd, _, arg = line.partition(" ")
            cmd, arg = cmd.upper(), arg.strip()

            if cmd == "AUTH":
                if self.tls_context is None or arg.upper() not in ("TLS", "TLS-C"):
                    send_line(conn, self.proto, "502 AUTH not supported on this service")
                    continue
                if isinstance(conn, ssl.SSLSocket):
                    send_line(conn, self.proto, "503 TLS already negotiated")
                    continue
                send_line(conn, self.proto, "234 AUTH TLS successful; begin TLS negotiation")
                try:
                    conn = self.tls_context.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError) as e:
                    log(self.proto, "**", f"TLS handshake failed: {e}")
                    return
                holder["conn"] = conn
                log(self.proto, "**", f"control channel secured: {conn.version()} / {conn.cipher()[0]}")
                state["pbsz"], state["prot"] = False, "C"

            elif cmd == "PBSZ":
                if not isinstance(conn, ssl.SSLSocket):
                    send_line(conn, self.proto, "503 PBSZ requires AUTH TLS first")
                else:
                    state["pbsz"] = True
                    send_line(conn, self.proto, "200 PBSZ=0")

            elif cmd == "PROT":
                if not state["pbsz"]:
                    send_line(conn, self.proto, "503 PBSZ must precede PROT")
                elif arg.upper() in ("C", "P"):
                    state["prot"] = arg.upper()
                    send_line(conn, self.proto, f"200 Protection level set to {arg.upper()}"
                              + (" (private: data channel encrypted)" if arg.upper() == "P" else " (clear)"))
                else:
                    send_line(conn, self.proto, "504 Only PROT C and PROT P are supported")

            elif cmd == "USER":
                if self.require_tls and not isinstance(conn, ssl.SSLSocket):
                    send_line(conn, self.proto, "530 Explicit FTPS: issue AUTH TLS before USER")
                    continue
                state["user"] = arg
                send_line(conn, self.proto, "331 User name okay, need password")

            elif cmd == "PASS":
                if config.FTP_USERS.get(state["user"]) == arg:
                    state["auth"] = True
                    send_line(conn, self.proto, "230 User logged in, proceed")
                else:
                    send_line(conn, self.proto, "530 Login incorrect")

            # QUIT, and the capability commands, are legal before login - a real
            # client (Windows ftp.exe) sends OPTS/FEAT/SYST before it logs in.
            elif cmd == "QUIT":
                send_line(conn, self.proto, "221 Goodbye")
                break

            elif cmd == "OPTS":
                if arg.upper().startswith("UTF8"):
                    send_line(conn, self.proto, "200 UTF8 set to on")
                else:
                    send_line(conn, self.proto, f"501 Option '{arg}' not understood")

            elif not state["auth"] and cmd not in ("SYST", "FEAT", "NOOP"):
                send_line(conn, self.proto, "530 Please login with USER and PASS")

            elif cmd == "SYST":
                send_line(conn, self.proto, "215 UNIX Type: L8")

            elif cmd == "FEAT":
                extra = b" AUTH TLS\r\n PBSZ\r\n PROT\r\n" if self.tls_context else b""
                conn.sendall(b"211-Features:\r\n PASV\r\n PORT\r\n SIZE\r\n UTF8\r\n" + extra + b"211 End\r\n")
                log(self.proto, "TX", "211 Features: PASV PORT SIZE UTF8" + (" AUTH-TLS PBSZ PROT" if extra else ""))

            elif cmd == "TYPE":
                state["type"] = arg.upper()
                kind = "ASCII" if arg.upper().startswith("A") else "BINARY"
                send_line(conn, self.proto, f"200 Type set to {arg.upper()} ({kind})")

            elif cmd == "PWD":
                send_line(conn, self.proto, f'257 "{state["cwd"]}" is the current directory')

            elif cmd == "CWD":
                target = self._resolve(arg)
                if target and os.path.isdir(target):
                    state["cwd"] = "/" + os.path.relpath(target, config.FTPROOT).replace("\\", "/")
                    state["cwd"] = state["cwd"].replace("/.", "")
                    send_line(conn, self.proto, "250 Directory changed")
                else:
                    send_line(conn, self.proto, "550 No such directory")

            elif cmd == "PASV":
                ds = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                ds.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                ds.bind((config.HOST, 0))
                ds.listen(1)
                ip, dport = ds.getsockname()
                state["data_sock"], state["data_addr"] = ds, None
                h = ip.replace(".", ",")
                p1, p2 = dport >> 8, dport & 0xFF
                send_line(conn, self.proto,
                          f"227 Entering Passive Mode ({h},{p1},{p2})")
                log(self.proto, "**", f"data channel waiting on {ip}:{dport}")

            elif cmd == "PORT":
                # PORT h1,h2,h3,h4,p1,p2 - the client tells us where to connect
                try:
                    n = [int(x) for x in arg.split(",")]
                    dip = ".".join(str(x) for x in n[:4])
                    dport = (n[4] << 8) + n[5]
                    if len(n) != 6 or any(not 0 <= x <= 255 for x in n) or dip != addr[0] or dport < 1024:
                        raise ValueError
                except (ValueError, IndexError):
                    send_line(conn, self.proto, "501 Syntax error in PORT argument")
                    continue
                if state["data_sock"]:
                    state["data_sock"].close()
                state["data_sock"] = None
                state["data_addr"] = (dip, dport)
                log(self.proto, "**", f"active mode: we will connect out to {dip}:{dport}")
                send_line(conn, self.proto, "200 PORT command successful")

            elif cmd in ("LIST", "NLST"):
                data = self._accept_data(conn, state)
                if not data:
                    continue
                send_line(conn, self.proto, "150 Opening data connection for file list")
                data = self._secure_data(conn, data, state)
                if not data:
                    continue
                folder = self._resolve("")
                out = ""
                for name in sorted(os.listdir(folder)):
                    full = os.path.join(folder, name)
                    size = os.path.getsize(full)
                    flag = "d" if os.path.isdir(full) else "-"
                    out += f"{flag}rw-r--r-- 1 ftp ftp {size:>10} Dec 10 00:00 {name}\r\n"
                data.sendall(out.encode())
                self._close_data(data)
                log(self.proto, "**", f"sent listing ({len(out)} bytes) on the data channel")
                send_line(conn, self.proto, "226 Transfer complete")

            elif cmd == "RETR":
                path = self._resolve(arg)
                if not path or not os.path.isfile(path):
                    send_line(conn, self.proto, "550 File not found")
                    continue
                data = self._accept_data(conn, state)
                if not data:
                    continue
                size = os.path.getsize(path)
                send_line(conn, self.proto,
                          f"150 Opening {state['type']} mode data connection for "
                          f"{arg} ({size} bytes)")
                data = self._secure_data(conn, data, state)
                if not data:
                    continue
                with open(path, "rb") as f:
                    sent = 0
                    while True:
                        chunk = f.read(4096)
                        if not chunk:
                            break
                        data.sendall(chunk)
                        sent += len(chunk)
                self._close_data(data)
                log(self.proto, "**", f"transferred {sent} bytes on the data channel")
                send_line(conn, self.proto, "226 Transfer complete")

            elif cmd == "STOR":
                path = self._resolve(arg)
                if not path or not os.path.isdir(os.path.dirname(path)) or os.path.isdir(path):
                    send_line(conn, self.proto, "550 Invalid destination")
                    continue
                data = self._accept_data(conn, state)
                if not data:
                    continue
                send_line(conn, self.proto, "150 Ready to receive file")
                data = self._secure_data(conn, data, state)
                if not data:
                    continue
                path = self._resolve(arg)
                got = 0
                with open(path, "wb") as f:
                    while True:
                        chunk = data.recv(4096)
                        if not chunk:
                            break
                        f.write(chunk)
                        got += len(chunk)
                self._close_data(data)
                log(self.proto, "**", f"stored {got} bytes into {os.path.basename(path)}")
                send_line(conn, self.proto, "226 Transfer complete")

            elif cmd == "SIZE":
                path = self._resolve(arg)
                if path and os.path.isfile(path):
                    send_line(conn, self.proto, f"213 {os.path.getsize(path)}")
                else:
                    send_line(conn, self.proto, "550 File not found")

            elif cmd == "NOOP":
                send_line(conn, self.proto, "200 NOOP ok")

            else:
                send_line(conn, self.proto, f"502 Command '{cmd}' not implemented")

    # ------------------------------------------------------------ helpers
    def _resolve(self, arg):
        """Join the argument to the ftp root, refusing to escape it."""
        rel = arg.lstrip("/\\") if arg else ""
        root = os.path.realpath(config.FTPROOT)
        full = os.path.realpath(os.path.join(root, rel))
        try:
            if os.path.commonpath([root, full]) != root:
                return None
        except ValueError:
            return None
        return full

    def _secure_data(self, conn, data, state):
        """Wrap the data connection in TLS when PROT P is in force.

        Called AFTER the 150 reply: a client only starts its TLS handshake on
        the data socket once it has read that reply on the control channel.
        """
        if self.require_tls and state["prot"] != "P":
            data.close()
            send_line(conn, self.proto, "522 Data channel must be protected: issue PROT P")
            return None
        if state["prot"] == "P" and self.tls_context is not None:
            try:
                data = self.tls_context.wrap_socket(data, server_side=True)
                log(self.proto, "**", "data channel protected (PROT P): " + data.version())
            except (ssl.SSLError, OSError) as e:
                send_line(conn, self.proto, f"425 TLS handshake on data channel failed ({e})")
                return None
        return data

    @staticmethod
    def _close_data(data):
        if isinstance(data, ssl.SSLSocket):
            try: data = data.unwrap()
            except (ssl.SSLError, OSError, ValueError): pass
        try: data.close()
        except OSError: pass

    def _accept_data(self, conn, state):
        """
        Obtain the data connection, whichever mode the client chose.

        ACTIVE  (PORT): we connect out to the address the client gave us.
        PASSIVE (PASV): we accept on the socket we opened and advertised.
        """
        if state.get("data_addr"):                      # --- active mode
            target = state["data_addr"]
            state["data_addr"] = None
            try:
                d = socket.create_connection(target, timeout=5)
                log(self.proto, "**", f"active-mode data connection made to "
                                 f"{target[0]}:{target[1]}")
                return d
            except OSError as e:
                send_line(conn, self.proto, f"425 Cannot open data connection ({e})")
                return None

        ds = state.get("data_sock")                     # --- passive mode
        if ds is None:
            send_line(conn, self.proto, "425 Use PASV or PORT first")
            return None
        state["data_sock"] = None
        ds.settimeout(5)
        try:
            data, daddr = ds.accept()
            log(self.proto, "**", f"passive-mode data connection from "
                             f"{daddr[0]}:{daddr[1]}")
            return data
        except socket.timeout:
            send_line(conn, self.proto, "425 Cannot open data connection")
            return None
        finally:
            ds.close()


if __name__ == "__main__":
    FTPServer().serve_forever()
