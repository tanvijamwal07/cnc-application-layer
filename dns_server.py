"""
Authoritative DNS server over UDP (RFC 1035).

Answers A and CNAME queries from the zone in config.py, follows CNAME chains,
and returns NXDOMAIN for unknown names.  Uses SOCK_DGRAM - connectionless,
one datagram in, one datagram out, which is the point of the practical.
"""

import socket, struct, threading
import config, dns_message as dm
from common import log, hexdump


class DNSServer:
    proto = "DNS"

    def __init__(self, host=None, port=None):
        self.host = host or config.HOST
        self.port = port or config.port("DNS")
        self.zone = config.DNS_ZONE
        self.running = False
        self.sock = None

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Deliberately NO SO_REUSEADDR here.  On a UDP port that another
        # process already holds (5353 is mDNS, for example) SO_REUSEADDR lets
        # the bind succeed while the datagrams are delivered to the other
        # socket - a silent failure.  Without it, a clash raises at once.
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.5)      # lets stop() end the loop on every OS
        self.running = True
        log("DNS", "**", f"server listening on {self.host}:{self.port} (UDP)")
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.handle(data, addr)
            except Exception as e:
                log("DNS", "**", f"handler error: {e!r}")

    def handle(self, data, addr):
        hdr = dm.parse_header(data)
        qname, qtype, qclass, _ = dm.parse_question(data)
        log("DNS", "RX", f"query id=0x{hdr['id']:04x} rd={hdr['rd']} "
                         f"{qname} {dm.RTYPE.get(qtype, qtype)} from {addr[0]}:{addr[1]}")
        log("DNS", "**", "query bytes on the wire:")
        print(hexdump(data))

        answers, rcode = [], 0
        name = qname
        for _hop in range(5):                       # follow a CNAME chain
            rec = self.zone.get(name.lower())
            if rec is None:
                if not answers:
                    rcode = 3                       # NXDOMAIN
                break
            rtype, value = rec
            if rtype == "CNAME" or dm.TYPE[rtype] == qtype:
                answers.append((name, rtype, value))
            if rtype == "CNAME" and qtype == dm.TYPE["A"]:
                name = value                        # resolve the target too
                continue
            break

        resp = dm.build_header(hdr["id"], qr=1, aa=1, rd=hdr["rd"], ra=0,
                               rcode=rcode, qd=1, an=len(answers))
        resp += dm.encode_name(qname) + struct.pack("!HH", qtype, qclass)
        for n, t, v in answers:
            resp += dm.encode_rr(n, t, v)

        for n, t, v in answers:
            log("DNS", "TX", f"answer  {n} {t} {v}  ttl=300")
        if rcode:
            log("DNS", "TX", f"response rcode={dm.RCODE[rcode]} (no such name)")
        self.sock.sendto(resp, addr)

    def stop(self):
        self.running = False
        t = getattr(self, "_thread", None)
        if t is not None and t is not threading.current_thread():
            t.join(1.5)
        try: self.sock.close()
        except (OSError, AttributeError): pass
        log("DNS", "**", "server stopped")

    def serve_forever(self):
        self.start()
        try:
            while True:
                threading.Event().wait(1)
        except KeyboardInterrupt:
            self.stop()


if __name__ == "__main__":
    DNSServer().serve_forever()
