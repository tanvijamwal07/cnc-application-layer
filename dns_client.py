"""
DNS resolver (an nslookup clone) speaking the real binary protocol over UDP.
"""

import socket, random, sys
import config, dns_message as dm
from common import log, hexdump


def resolve(qname, qtype="A", show_hex=False):
    if not qname.endswith("."):
        qname += "."
    ident = random.randint(0, 0xFFFF)
    query = dm.build_query(ident, qname, qtype)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    log("DNS", "TX", f"query id=0x{ident:04x} {qname} {qtype}")
    if show_hex:
        print(hexdump(query))
    s.sendto(query, (config.HOST, config.port("DNS")))

    try:
        data, _ = s.recvfrom(512)
    except socket.timeout:
        log("DNS", "**", "no response - timed out")
        return []
    finally:
        s.close()

    hdr = dm.parse_header(data)
    if hdr["id"] != ident:
        log("DNS", "**", "transaction ID mismatch - discarded")
        return []

    _qn, _qt, _qc, offset = dm.parse_question(data)
    records = []
    for _ in range(hdr["ancount"]):
        rr, offset = dm.parse_rr(data, offset)
        records.append(rr)

    log("DNS", "RX", f"response aa={hdr['aa']} rcode={dm.RCODE.get(hdr['rcode'])} "
                     f"answers={hdr['ancount']}")
    for rr in records:
        log("DNS", "RX", f"  {rr['name']}  {rr['ttl']}  IN  {rr['type']}  {rr['value']}")
    if not records:
        log("DNS", "RX", f"  ** server can't find {qname}: NXDOMAIN")
    return records


def demo():
    log("DNS", "**", "=== 1. A record lookup ===")
    resolve("www.cnclab.local", "A", show_hex=True)
    log("DNS", "**", "=== 2. another A record ===")
    resolve("smvdu.cnclab.local", "A")
    log("DNS", "**", "=== 3. CNAME, resolved through to the A record ===")
    resolve("web.cnclab.local", "A")
    log("DNS", "**", "=== 4. name that does not exist ===")
    resolve("nosuchhost.cnclab.local", "A")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        resolve(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "A")
    else:
        demo()
