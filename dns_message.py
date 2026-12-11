"""
DNS message encoder / decoder  (RFC 1035) - shared by the DNS server and client.

Message format implemented here:

    +---------------------+
    |        Header       |   12 bytes: ID, flags, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    +---------------------+
    |       Question      |   QNAME (length-prefixed labels), QTYPE, QCLASS
    +---------------------+
    |        Answer       |   NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA
    +---------------------+
"""

import struct

TYPE  = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
RTYPE = {v: k for k, v in TYPE.items()}
CLASS_IN = 1

RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
         4: "NOTIMP", 5: "REFUSED"}


# ----------------------------------------------------------------- names
def encode_name(name):
    """www.example.com.  ->  b'\\x03www\\x07example\\x03com\\x00'"""
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def decode_name(msg, offset):
    """Decode a (possibly compressed) QNAME.  Returns (name, new_offset)."""
    labels, jumped, original = [], False, offset
    while True:
        length = msg[offset]
        if length & 0xC0 == 0xC0:                 # compression pointer
            pointer = struct.unpack("!H", msg[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                original = offset + 2
            offset, jumped = pointer, True
            continue
        offset += 1
        if length == 0:
            break
        labels.append(msg[offset:offset + length].decode("ascii", "replace"))
        offset += length
    name = ".".join(labels) + "."
    return name, (original if jumped else offset)


# ----------------------------------------------------------------- header
def build_header(ident, qr=0, opcode=0, aa=0, tc=0, rd=1, ra=0, rcode=0,
                 qd=1, an=0, ns=0, ar=0):
    flags = (qr << 15) | (opcode << 11) | (aa << 10) | (tc << 9) | \
            (rd << 8) | (ra << 7) | rcode
    return struct.pack("!HHHHHH", ident, flags, qd, an, ns, ar)


def parse_header(msg):
    ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", msg[:12])
    return {
        "id": ident, "qr": (flags >> 15) & 1, "opcode": (flags >> 11) & 0xF,
        "aa": (flags >> 10) & 1, "tc": (flags >> 9) & 1, "rd": (flags >> 8) & 1,
        "ra": (flags >> 7) & 1, "rcode": flags & 0xF,
        "qdcount": qd, "ancount": an, "nscount": ns, "arcount": ar,
    }


# ----------------------------------------------------------------- query
def build_query(ident, qname, qtype="A"):
    body = encode_name(qname) + struct.pack("!HH", TYPE[qtype], CLASS_IN)
    return build_header(ident, qr=0, rd=1, qd=1) + body


def parse_question(msg, offset=12):
    qname, offset = decode_name(msg, offset)
    qtype, qclass = struct.unpack("!HH", msg[offset:offset + 4])
    return qname, qtype, qclass, offset + 4


# ----------------------------------------------------------------- answer
def encode_rr(name, rtype, value, ttl=300):
    """Build one resource record."""
    if rtype == "A":
        rdata = bytes(int(x) for x in value.split("."))
    else:                                   # CNAME, NS - a domain name
        rdata = encode_name(value)
    return (encode_name(name)
            + struct.pack("!HHIH", TYPE[rtype], CLASS_IN, ttl, len(rdata))
            + rdata)


def parse_rr(msg, offset):
    name, offset = decode_name(msg, offset)
    rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", msg[offset:offset + 10])
    offset += 10
    rdata = msg[offset:offset + rdlen]
    if rtype == TYPE["A"]:
        value = ".".join(str(b) for b in rdata)
    elif rtype in (TYPE["CNAME"], TYPE["NS"]):
        value, _ = decode_name(msg, offset)
    else:
        value = rdata.hex()
    return {"name": name, "type": RTYPE.get(rtype, rtype), "ttl": ttl,
            "value": value}, offset + rdlen
