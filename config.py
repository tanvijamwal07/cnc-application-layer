"""
Central configuration for the Application Layer project.

Every server binds to the loopback interface on a HIGH (>1024) port so that
the whole project runs without administrator rights.  The real IANA port for
each protocol is recorded next to it, because that is what the protocol uses
in production and what the viva will ask about.
"""

HOST = "127.0.0.1"

#  protocol : (port we use, real IANA port, transport)
PORTS = {
    "HTTP":   (8080, 80,  "TCP"),
    "DNS":    (5300, 53,  "UDP"),   # NOT 5353: that is mDNS and is usually taken
    "FTP":    (2121, 21,  "TCP"),   # control connection; data is 20 / passive
    "SMTP":   (2525, 25,  "TCP"),
    "POP3":   (1110, 110, "TCP"),
    "TELNET": (2323, 23,  "TCP"),
    "DHCP":   (6767, 67,  "UDP"),   # real: server 67, client 68
    # ---- additions: secure and mail-access variants -----------------
    "HTTPS":  (8443, 443, "TCP/TLS"),
    "FTPS":   (2122, 21,  "TCP/TLS"),   # explicit FTPS: AUTH TLS on the control port
    "SSH":    (2222, 22,  "TCP/SSH"),
    "IMAP":   (1143, 143, "TCP"),
    "IMAPS":  (1993, 993, "TCP/TLS"),   # implicit TLS
}

#: protocols started by the original seven-server demonstration
CLASSIC = ("HTTP", "DNS", "FTP", "SMTP", "POP3", "TELNET", "DHCP")
#: the five secure and mail-access secure / mail-access variants
SECURE = ("HTTPS", "FTPS", "SSH", "IMAP", "IMAPS")

def port(name):
    return PORTS[name][0]

# ---------------------------------------------------------------- directories
import os
BASE     = os.path.dirname(os.path.abspath(__file__))
WWWROOT  = os.path.join(BASE, "www")
FTPROOT  = os.path.join(BASE, "ftproot")
MAILDIR  = os.path.join(BASE, "maildir")
TRANSCR  = os.path.join(BASE, "transcripts")
CERTDIR  = os.path.join(BASE, "certs")      # generated local TLS / SSH key material

# ---------------------------------------------------------------- credentials
# Demonstration accounts only.  These are lab fixtures, not real secrets.
FTP_USERS  = {"student": "cnc2026"}
MAIL_USERS = {"user1": "1234", "user2": "1234"}
CLI_USERS  = {"admin": "cisco123"}
MAIL_DOMAIN = "cnclab.local"

# ---------------------------------------------------------------- DNS zone
DNS_ZONE = {
    "www.cnclab.local.":    ("A", "127.0.0.1"),
    "mail.cnclab.local.":   ("A", "127.0.0.1"),
    "ftp.cnclab.local.":    ("A", "127.0.0.1"),
    "smvdu.cnclab.local.":  ("A", "10.0.0.25"),
    "router.cnclab.local.": ("A", "192.168.1.1"),
    "web.cnclab.local.":    ("CNAME", "www.cnclab.local."),
}

# ---------------------------------------------------------------- DHCP pool
DHCP_POOL = {
    "network":  "192.168.50.0",
    "mask":     "255.255.255.0",
    "first":    "192.168.50.100",
    "last":     "192.168.50.150",
    "router":   "192.168.50.1",
    "dns":      "192.168.50.1",
    "lease":    86400,
}
