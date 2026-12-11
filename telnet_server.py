"""
TELNET server (RFC 854) - remote terminal access over the Network Virtual
Terminal (NVT).

Two things make Telnet different from the other text protocols here:

  1. OPTION NEGOTIATION.  Before any user data, both ends exchange 3-byte
     sequences  IAC <WILL|WONT|DO|DONT> <option>.  IAC is 255.
  2. The NVT itself - a character stream, not a line protocol, so the server
     echoes characters back and the client renders them.

The shell exposed here is a SIMULATED Cisco-style CLI with a fixed command
table.  It never executes anything on the host operating system, which keeps
the demonstration safe to run and marks-friendly for a networking course.
"""

import socket
import config
from common import TCPServer, log, recv_line, send_line

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT = {1: "ECHO", 3: "SUPPRESS-GO-AHEAD", 24: "TERMINAL-TYPE", 31: "NAWS"}
VERB = {251: "WILL", 252: "WONT", 253: "DO", 254: "DONT"}

BANNER = """
*************************************************************
*   SMVDU - Computer Network and Communications Laboratory   *
*   Application Layer Project : TELNET / NVT demonstration   *
*   Unauthorised access is prohibited.                       *
*************************************************************
"""

RUNNING_CONFIG = """Building configuration...

Current configuration : 612 bytes
!
version 15.1
hostname R1
!
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 ip address 192.168.2.1 255.255.255.0
 no shutdown
!
ip route 0.0.0.0 0.0.0.0 192.168.2.254
!
line vty 0 4
 login
!
end"""

IP_INT_BRIEF = """Interface              IP-Address      OK? Method Status    Protocol
GigabitEthernet0/0     192.168.1.1     YES manual up        up
GigabitEthernet0/1     192.168.2.1     YES manual up        up
Vlan1                  unassigned      YES unset  admin down down"""

IP_ROUTE = """Codes: C - connected, S - static, R - RIP

C    192.168.1.0/24 is directly connected, GigabitEthernet0/0
C    192.168.2.0/24 is directly connected, GigabitEthernet0/1
S*   0.0.0.0/0 [1/0] via 192.168.2.254"""

HELP = """Simulated commands available in this demonstration:
  show version              software and uptime
  show ip interface brief   interface table
  show ip route             routing table
  show running-config       the live configuration
  show users                who is logged in
  ping <ip>                 simulated ICMP echo
  help | ?                  this list
  exit | logout | quit      close the Telnet session"""

VERSION = """Cisco IOS Software, Simulated by CNC Application Layer Project
Python socket implementation, telnet_server.py
R1 uptime is 0 minutes
System returned to ROM by power-on"""


class TelnetServer(TCPServer):
    proto = "TELNET"

    def handle(self, conn, addr):
        # ---- 1. option negotiation ---------------------------------------
        self.negotiate(conn)

        # ---- 2. login ----------------------------------------------------
        conn.sendall(BANNER.replace("\n", "\r\n").encode())
        conn.sendall(b"User Access Verification\r\n\r\nUsername: ")
        log("TELNET", "TX", "Username:")
        user = self.read_line(conn)
        log("TELNET", "RX", f"username = {user}")
        conn.sendall(b"Password: ")
        log("TELNET", "TX", "Password:")
        pw = self.read_line(conn)
        log("TELNET", "RX", "password = ********")

        if config.CLI_USERS.get(user) != pw:
            conn.sendall(b"% Authentication failed\r\n")
            log("TELNET", "TX", "% Authentication failed - closing session")
            return

        log("TELNET", "**", f"user '{user}' authenticated from {addr[0]}")
        conn.sendall(b"\r\nR1>")

        # ---- 3. command loop ---------------------------------------------
        enabled = False
        while True:
            line = self.read_line(conn)
            if line is None:
                break
            cmd = " ".join(line.strip().split())
            if cmd:
                log("TELNET", "RX", cmd)

            if cmd in ("exit", "logout", "quit"):
                conn.sendall(b"\r\nConnection closed by foreign host.\r\n")
                log("TELNET", "TX", "Connection closed by foreign host.")
                break
            elif cmd == "enable":
                enabled = True
                out = ""
            elif cmd in ("?", "help"):
                out = HELP
            elif cmd == "show version":
                out = VERSION
            elif cmd in ("show ip interface brief", "show ip int brief",
                         "sh ip int br"):
                out = IP_INT_BRIEF
            elif cmd == "show ip route":
                out = IP_ROUTE
            elif cmd in ("show running-config", "show run"):
                out = RUNNING_CONFIG if enabled else \
                      "% Invalid input - use 'enable' first"
            elif cmd == "show users":
                out = ("    Line       User       Host(s)      Idle Location\n"
                       f"*  0 vty 0    {user:<10} idle         00:00:00 {addr[0]}")
            elif cmd.startswith("ping "):
                target = cmd.split()[1]
                out = ("Type escape sequence to abort.\n"
                       f"Sending 5, 100-byte ICMP Echos to {target}, timeout is 2 seconds:\n"
                       "!!!!!\n"
                       "Success rate is 100 percent (5/5), round-trip min/avg/max = 1/2/4 ms")
            elif cmd == "":
                out = ""
            else:
                out = f"% Unknown command: '{cmd}'   (type ? for the list)"

            if out:
                conn.sendall(b"\r\n" + out.replace("\n", "\r\n").encode())
                log("TELNET", "TX", f"<{len(out)} bytes of command output>")
            prompt = b"\r\nR1#" if enabled else b"\r\nR1>"
            conn.sendall(prompt)

    # ------------------------------------------------------- negotiation
    def negotiate(self, conn):
        """Offer to echo and to suppress go-ahead - normal server behaviour."""
        offers = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 31])
        conn.sendall(offers)
        log("TELNET", "TX", "IAC WILL ECHO | IAC WILL SUPPRESS-GO-AHEAD | IAC DO NAWS")

    def read_line(self, conn, maxlen=512):
        """
        Read a line, consuming and logging any IAC option sequences that the
        client interleaves with the data.
        """
        buf = b""
        while len(buf) < maxlen:
            ch = conn.recv(1)
            if not ch:
                return None if not buf else buf.decode("ascii", "replace").strip()
            b = ch[0]
            if b == IAC:
                verb = conn.recv(1)
                if not verb:
                    break
                v = verb[0]
                if v in (WILL, WONT, DO, DONT):
                    opt = conn.recv(1)[0]
                    log("TELNET", "RX",
                        f"IAC {VERB[v]} {OPT.get(opt, opt)}  (option negotiation)")
                elif v == SB:                       # sub-negotiation
                    sub = b""
                    while not sub.endswith(bytes([IAC, SE])):
                        c = conn.recv(1)
                        if not c:
                            break
                        sub += c
                    log("TELNET", "RX", f"IAC SB ... IAC SE ({len(sub)} bytes)")
                continue
            if b == 13:          # CR ends the line; swallow the LF or NUL
                nxt = conn.recv(1, socket.MSG_PEEK)
                if nxt in (b"\n", b"\x00"):
                    conn.recv(1)
                return buf.decode("ascii", "replace").strip()
            if b == 10:          # a bare LF also ends the line
                return buf.decode("ascii", "replace").strip()
            if b == 8 or b == 127:                  # backspace
                buf = buf[:-1]
                continue
            buf += ch
        return buf.decode("ascii", "replace").strip()


if __name__ == "__main__":
    TelnetServer().serve_forever()
