"""
analytics_lab.py - persistent event analytics and an offline capture reader.

No GUI code lives here, so everything is unit-testable.

EventStore   SQLite database of event METADATA (never message bodies):
             session id, event id, date, time, protocol, direction.
             The pair (session id, event id) is the primary key, so storing the
             same event twice is harmless (de-duplication).
read_pcap    A small pure-Python reader for classic libpcap files.  It parses
             Ethernet / IPv4 / TCP / UDP / ICMP headers only - it never
             captures traffic, never needs Npcap or root rights, and cannot
             decrypt TLS payloads.
"""

import os
import socket
import sqlite3
import struct
import threading
import time
from collections import Counter

DEFAULT_DB = os.path.join(os.path.expanduser("~"), ".netlayer-lab", "events.sqlite3")
CHART_LIMIT = 5000      # events summarised in the chart
TABLE_LIMIT = 500       # rows shown in the table
PCAP_PACKET_LIMIT = 2000


# ===================================================================== SQLite
class EventStore:
    def __init__(self, path=None, session=None):
        self.path = path or os.environ.get("NETLAYER_DB") or DEFAULT_DB
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.session = session or time.strftime("%Y%m%d-%H%M%S")
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                session_id TEXT NOT NULL,
                event_id   INTEGER NOT NULL,
                day        TEXT NOT NULL,
                clock      TEXT NOT NULL,
                protocol   TEXT NOT NULL,
                direction  TEXT NOT NULL,
                PRIMARY KEY (session_id, event_id)
            )""")
        self.db.execute("CREATE INDEX IF NOT EXISTS ix_proto ON events(protocol)")
        self.db.commit()

    def add(self, events):
        """Store metadata of events produced by common.log().  Returns rows added."""
        rows = [(self.session, e["id"], e.get("date", ""), e["timestamp"],
                 e["protocol"], e["direction"]) for e in events]
        if not rows:
            return 0
        with self._lock:
            before = self.db.total_changes
            self.db.executemany("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?)", rows)
            self.db.commit()
            return self.db.total_changes - before

    @staticmethod
    def _where(protocol, direction):
        clauses, args = [], []
        if protocol and protocol != "ALL":
            clauses.append("protocol = ?"); args.append(protocol)
        if direction and direction != "ALL":
            clauses.append("direction = ?"); args.append(direction)
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", args

    def rows(self, protocol="ALL", direction="ALL", limit=TABLE_LIMIT):
        where, args = self._where(protocol, direction)
        with self._lock:
            cur = self.db.execute(
                f"SELECT day, clock, protocol, direction FROM events{where} "
                f"ORDER BY rowid DESC LIMIT ?", args + [limit])
            return cur.fetchall()

    def summary(self, protocol="ALL", direction="ALL", limit=CHART_LIMIT):
        """{protocol: {direction: count}} over the most recent `limit` matches."""
        where, args = self._where(protocol, direction)
        with self._lock:
            cur = self.db.execute(
                f"SELECT protocol, direction FROM events{where} "
                f"ORDER BY rowid DESC LIMIT ?", args + [limit])
            out = {}
            for proto, d in cur:
                out.setdefault(proto, Counter())[d] += 1
            return out

    def count(self):
        with self._lock:
            return self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def clear(self):
        with self._lock:
            self.db.execute("DELETE FROM events"); self.db.commit()

    def close(self):
        with self._lock:
            self.db.close()


def csv_safe(value):
    """Neutralise spreadsheet formula injection in exported text cells."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


# ===================================================================== PCAP
class PcapError(ValueError):
    pass


def read_pcap(path, limit=PCAP_PACKET_LIMIT):
    """
    Parse up to `limit` packets of a classic pcap file.

    Returns {"packets": [...], "endpoints": Counter, "protocols": Counter,
             "truncated": bool, "link_type": int}.  Each packet is a dict with
    index, time, length, protocol, src, dst, sport, dport.
    """
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            raise PcapError("File is too short to be a pcap capture")
        magic = header[:4]
        if magic == b"\x0a\x0d\x0d\x0a":
            raise PcapError("pcapng files are not supported - save as classic pcap")
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise PcapError("Not a classic pcap file (bad magic number)")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        link_type = struct.unpack(endian + "I", header[20:24])[0]

        packets, endpoints, protocols = [], Counter(), Counter()
        truncated = False
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            if len(packets) >= limit:
                truncated = True
                break
            sec, frac, caplen, origlen = struct.unpack(endian + "IIII", rec)
            if caplen > 262144:
                raise PcapError("Corrupt record length")
            data = f.read(caplen)
            if len(data) < caplen:
                break
            info = _decode(data, link_type)
            info.update(index=len(packets) + 1, time=sec + frac / (1e9 if nano else 1e6),
                        length=origlen)
            packets.append(info)
            protocols[info["protocol"]] += 1
            if info["src"]:
                endpoints[info["src"] + (f":{info['sport']}" if info["sport"] else "")] += 1
                endpoints[info["dst"] + (f":{info['dport']}" if info["dport"] else "")] += 1
    return {"packets": packets, "endpoints": endpoints, "protocols": protocols,
            "truncated": truncated, "link_type": link_type}


def _decode(data, link_type):
    info = dict(protocol="other", src="", dst="", sport=0, dport=0)
    if link_type == 1 and len(data) >= 14:          # Ethernet
        ethertype = struct.unpack("!H", data[12:14])[0]
        payload = data[14:]
        if ethertype == 0x8100 and len(payload) >= 4:       # 802.1Q VLAN tag
            ethertype = struct.unpack("!H", payload[2:4])[0]
            payload = payload[4:]
        if ethertype == 0x0806:
            info["protocol"] = "ARP"
            return info
        if ethertype != 0x0800:
            info["protocol"] = f"ethertype 0x{ethertype:04x}"
            return info
    elif link_type == 101 and data:                 # raw IP
        payload = data
    elif link_type == 0 and len(data) > 4:          # BSD loopback
        payload = data[4:]
    else:
        info["protocol"] = f"link type {link_type}"
        return info
    if len(payload) < 20 or payload[0] >> 4 != 4:
        info["protocol"] = "non-IPv4"
        return info
    ihl = (payload[0] & 0x0F) * 4
    proto = payload[9]
    info["src"] = socket.inet_ntoa(payload[12:16])
    info["dst"] = socket.inet_ntoa(payload[16:20])
    seg = payload[ihl:]
    if proto == 6 and len(seg) >= 4:
        info["protocol"] = "TCP"
        info["sport"], info["dport"] = struct.unpack("!HH", seg[:4])
    elif proto == 17 and len(seg) >= 4:
        info["protocol"] = "UDP"
        info["sport"], info["dport"] = struct.unpack("!HH", seg[:4])
    elif proto == 1:
        info["protocol"] = "ICMP"
    else:
        info["protocol"] = f"IP proto {proto}"
    return info


def write_sample_pcap(path):
    """
    Write a SYNTHETIC five-packet capture so the PCAP inspector can be tried
    without Wireshark.  The packets are constructed by hand - they are NOT a
    capture of this laboratory's traffic.
    """
    def ip(proto, src, dst, payload):
        total = 20 + len(payload)
        return (struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                            socket.inet_aton(src), socket.inet_aton(dst)) + payload)

    def eth(payload):
        return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00" + payload

    def tcp(sport, dport, flags):
        return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0)

    def udp(sport, dport, payload):
        return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

    frames = [
        eth(ip(6, "192.168.50.10", "192.168.50.1", tcp(51000, 8080, 0x02))),     # SYN
        eth(ip(6, "192.168.50.1", "192.168.50.10", tcp(8080, 51000, 0x12))),     # SYN-ACK
        eth(ip(17, "192.168.50.10", "192.168.50.1", udp(52000, 5300, b"\x12\x34" + b"\x01\x00" + b"\x00" * 8))),
        eth(ip(17, "192.168.50.10", "255.255.255.255", udp(68, 67, b"\x01" + b"\x00" * 40))),
        eth(ip(1, "192.168.50.10", "192.168.50.1", b"\x08\x00\x00\x00\x00\x01\x00\x01")),
    ]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        t = 1_700_000_000
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", t, i * 1000, len(fr), len(fr)) + fr)
    return path
