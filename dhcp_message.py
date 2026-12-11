"""
DHCP message encoder / decoder  (RFC 2131) - the BOOTP packet plus options.

Fixed header (236 bytes) then the magic cookie 63 82 53 63 then TLV options:

   op(1) htype(1) hlen(1) hops(1)
   xid(4)
   secs(2) flags(2)
   ciaddr(4) yiaddr(4) siaddr(4) giaddr(4)
   chaddr(16)  sname(64)  file(128)
   63 82 53 63 | tag len value | ... | 255
"""

import struct, random

BOOTREQUEST, BOOTREPLY = 1, 2
MAGIC = bytes([99, 130, 83, 99])

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = range(1, 9)
MSGNAME = {1: "DHCPDISCOVER", 2: "DHCPOFFER", 3: "DHCPREQUEST", 4: "DHCPDECLINE",
           5: "DHCPACK", 6: "DHCPNAK", 7: "DHCPRELEASE", 8: "DHCPINFORM"}

OPTNAME = {1: "Subnet Mask", 3: "Router", 6: "DNS Server", 12: "Host Name",
           50: "Requested IP", 51: "IP Lease Time", 53: "DHCP Message Type",
           54: "DHCP Server Identifier", 55: "Parameter Request List",
           61: "Client Identifier", 255: "End"}


def ip2b(ip):
    return bytes(int(x) for x in ip.split("."))


def b2ip(b):
    return ".".join(str(x) for x in b)


def mac2b(mac):
    return bytes(int(x, 16) for x in mac.split(":"))


def b2mac(b):
    return ":".join(f"{x:02x}" for x in b[:6])


def build(op, xid, mac, yiaddr="0.0.0.0", siaddr="0.0.0.0",
          ciaddr="0.0.0.0", options=None, flags=0x8000):
    """Assemble a complete DHCP datagram."""
    pkt = struct.pack("!BBBB", op, 1, 6, 0)            # op htype hlen hops
    pkt += struct.pack("!I", xid)
    pkt += struct.pack("!HH", 0, flags)                # secs, flags (broadcast)
    pkt += ip2b(ciaddr) + ip2b(yiaddr) + ip2b(siaddr) + ip2b("0.0.0.0")
    pkt += mac2b(mac).ljust(16, b"\x00")               # chaddr
    pkt += b"\x00" * 64 + b"\x00" * 128                # sname, file
    pkt += MAGIC

    for tag, value in (options or []):
        if isinstance(value, int):
            value = bytes([value]) if tag == 53 else struct.pack("!I", value)
        elif isinstance(value, str):
            value = ip2b(value) if value.count(".") == 3 else value.encode()
        pkt += bytes([tag, len(value)]) + value
    pkt += b"\xff"                                     # option 255 = End
    return pkt


def parse(data):
    """Decode a datagram into a dictionary."""
    op, htype, hlen, hops = struct.unpack("!BBBB", data[:4])
    xid = struct.unpack("!I", data[4:8])[0]
    secs, flags = struct.unpack("!HH", data[8:12])
    msg = {
        "op": op, "htype": htype, "hlen": hlen, "hops": hops, "xid": xid,
        "secs": secs, "flags": flags,
        "ciaddr": b2ip(data[12:16]), "yiaddr": b2ip(data[16:20]),
        "siaddr": b2ip(data[20:24]), "giaddr": b2ip(data[24:28]),
        "chaddr": b2mac(data[28:44]), "options": {},
    }
    if data[236:240] != MAGIC:
        return msg
    i = 240
    while i < len(data):
        tag = data[i]
        if tag == 255:
            break
        if tag == 0:
            i += 1
            continue
        length = data[i + 1]
        value = data[i + 2:i + 2 + length]
        msg["options"][tag] = value
        i += 2 + length
    msg["type"] = msg["options"].get(53, b"\x00")[0]
    return msg


def describe(msg):
    """Human readable dump, the way a packet analyser would show it."""
    out = [f"op={msg['op']} ({'BOOTREQUEST' if msg['op']==1 else 'BOOTREPLY'})"
           f"  htype=1 (Ethernet)  hlen=6",
           f"xid=0x{msg['xid']:08x}  flags=0x{msg['flags']:04x}"
           f"{'  (broadcast)' if msg['flags'] & 0x8000 else ''}",
           f"ciaddr={msg['ciaddr']}  yiaddr={msg['yiaddr']}  "
           f"siaddr={msg['siaddr']}  giaddr={msg['giaddr']}",
           f"chaddr={msg['chaddr']}"]
    for tag, value in msg["options"].items():
        name = OPTNAME.get(tag, f"option {tag}")
        if tag == 53:
            shown = MSGNAME.get(value[0], value[0])
        elif tag == 51:
            shown = f"{struct.unpack('!I', value)[0]} seconds"
        elif tag == 55:
            shown = ", ".join(OPTNAME.get(b, str(b)) for b in value)
        elif len(value) == 4 and tag in (1, 3, 6, 50, 54):
            shown = b2ip(value)
        else:
            shown = value.decode("ascii", "replace")
        out.append(f"  option {tag:<3} {name:<24} = {shown}")
    return "\n".join(out)


def new_xid():
    return random.randint(0, 0xFFFFFFFF)
