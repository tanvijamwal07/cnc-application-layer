"""
protocol_info.py - static reference data about the twelve protocols.

Used by the GUI (overview tiles, OSI explorer, reference table) and by the
report.  Nothing here touches the network.
"""
import config

# name: (full name, purpose, RFC, service model, security, modules, colour, sample app payload bytes)
INFO = {
    "HTTP":   ("Hypertext Transfer Protocol", "Web requests and responses", "RFC 9110 / 9112",
               "request / response, stateless", "none (plaintext)", "http_server.py, http_client.py", "#38bdf8", 96),
    "DNS":    ("Domain Name System", "Name resolution (lab zone: A / CNAME)", "RFC 1034 / 1035",
               "query / response, datagram", "none", "dns_server.py, dns_client.py, dns_message.py", "#a78bfa", 38),
    "FTP":    ("File Transfer Protocol", "File transfer; separate control and data connections", "RFC 959",
               "two TCP connections (control + data)", "plaintext login", "ftp_server.py, ftp_client.py", "#fb923c", 40),
    "SMTP":   ("Simple Mail Transfer Protocol", "Mail submission and relay", "RFC 5321",
               "push, store-and-forward", "none", "smtp_server.py, smtp_client.py", "#f472b6", 160),
    "POP3":   ("Post Office Protocol v3", "Mailbox retrieval", "RFC 1939",
               "pull, 3-state session", "plaintext login", "pop3_server.py, pop3_client.py", "#facc15", 24),
    "TELNET": ("Network Virtual Terminal", "Plaintext simulated router terminal", "RFC 854 / 855",
               "character stream + option negotiation", "none (plaintext)", "telnet_server.py, telnet_client.py", "#94a3b8", 20),
    "DHCP":   ("Dynamic Host Configuration Protocol", "DORA address allocation on loopback", "RFC 2131 / 2132",
               "broadcast discovery, datagram", "none", "dhcp_server.py, dhcp_client.py, dhcp_message.py", "#2dd4bf", 300),
    "HTTPS":  ("HTTP over TLS", "Encrypted web requests (verified certificate)", "RFC 9110 + RFC 8446",
               "request / response inside TLS 1.2+", "TLS, certificate verified", "secure_lab.py", "#34d399", 96),
    "FTPS":   ("FTP over TLS (explicit)", "AUTH TLS, PBSZ 0, PROT P", "RFC 4217",
               "FTP with TLS control + data", "TLS on control and data", "secure_lab.py, ftp_server.py", "#f97316", 40),
    "SSH":    ("Secure Shell", "Encrypted simulated router commands", "RFC 4251",
               "encrypted channel, exec request", "host-key pinning, password auth", "mail_ssh_lab.py", "#60a5fa", 48),
    "IMAP":   ("Internet Message Access Protocol", "Read-only server-side mailbox access", "RFC 3501",
               "stateful, tagged commands", "plaintext login", "mail_ssh_lab.py", "#e879f9", 40),
    "IMAPS":  ("IMAP over implicit TLS", "Read-only mailbox access inside TLS", "RFC 8314",
               "IMAP inside TLS from the first byte", "TLS, certificate verified", "mail_ssh_lab.py", "#c084fc", 40),
}
ORDER = list(INFO)
TLS_OVERHEAD = 22      # one TLS 1.3 record: 5-byte header + 1 content-type + 16-byte tag


def color(name):
    return INFO[name][6] if name in INFO else "#64748b"


def transport(name):
    """'TCP' or 'UDP' as seen by the transport layer (TLS / SSH ride on TCP)."""
    return "UDP" if config.PORTS[name][2] == "UDP" else "TCP"


def uses_tls(name):
    return name in ("HTTPS", "FTPS", "IMAPS")


def table_rows():
    rows = []
    for n in ORDER:
        full, purpose, rfc, model, sec, mods, _, _ = INFO[n]
        lab, real, tr = config.PORTS[n]
        rows.append((n, full, tr, lab, real, rfc, model, sec, mods))
    return rows


OSI_LAYERS = [
    (7, "Application", "HTTP, DNS, FTP, SMTP, POP3, Telnet, DHCP, IMAP, SSH", "Application messages"),
    (6, "Presentation", "Encoding, serialisation, encryption concepts (TLS is often placed here)", "Encoded data"),
    (5, "Session", "Dialogue management concepts (TLS / SSH sessions are often placed here)", "Session data"),
    (4, "Transport", "TCP reliable stream or UDP datagrams; port numbers", "Segment / datagram"),
    (3, "Network", "IPv4 addressing and routing", "Packet"),
    (2, "Data link", "Ethernet framing, MAC addresses, FCS", "Frame"),
    (1, "Physical", "Electrical, optical or radio signalling", "Bits"),
]
