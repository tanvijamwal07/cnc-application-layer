"""
DHCP server (RFC 2131) - the DORA exchange over UDP.

    DISCOVER  client -> server   "is anyone there, I need an address"
    OFFER     server -> client   "you may have 192.168.50.100"
    REQUEST   client -> server   "I formally request that address"
    ACK       server -> client   "it is yours for 86400 seconds"

Also handles RELEASE (address returned to the pool) and sends NAK when a
client requests an address the server cannot give.

A real server binds UDP/67 and replies to the broadcast address because the
client has no IP yet.  Here both ends are on the loopback interface and a
high port, so the reply is unicast back to the client's source port - the
protocol logic is identical, only the delivery differs.
"""

import socket, struct, threading
import config, dhcp_message as dm
from common import log, hexdump


class DHCPServer:
    proto = "DHCP"

    def __init__(self, host=None, port=None):
        self.host = host or config.HOST
        self.port = port or config.port("DHCP")
        self.pool = self._build_pool()
        self.leases = {}          # mac -> ip
        self.offered = {}         # mac -> ip
        self.running = False
        self.sock = None

    def _build_pool(self):
        first = config.DHCP_POOL["first"].split(".")
        last = config.DHCP_POOL["last"].split(".")
        base = ".".join(first[:3])
        return [f"{base}.{i}" for i in range(int(first[3]), int(last[3]) + 1)]

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Deliberately NO SO_REUSEADDR here.  On a UDP port that another
        # process already holds (5353 is mDNS, for example) SO_REUSEADDR lets
        # the bind succeed while the datagrams are delivered to the other
        # socket - a silent failure.  Without it, a clash raises at once.
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.5)      # lets stop() end the loop on every OS
        self.running = True
        log("DHCP", "**", f"server listening on {self.host}:{self.port} (UDP)")
        log("DHCP", "**", f"pool {self.pool[0]} - {self.pool[-1]}, "
                          f"mask {config.DHCP_POOL['mask']}, "
                          f"router {config.DHCP_POOL['router']}")
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.handle(data, addr)
            except Exception as e:
                log("DHCP", "**", f"handler error: {e!r}")

    def _free_address(self, mac):
        if mac in self.leases:
            return self.leases[mac]
        if mac in self.offered:
            return self.offered[mac]
        taken = set(self.leases.values()) | set(self.offered.values())
        for ip in self.pool:
            if ip not in taken:
                return ip
        return None

    def _common_options(self, kind):
        p = config.DHCP_POOL
        return [(53, kind), (54, self.host),
                (1, p["mask"]), (3, p["router"]), (6, p["dns"]),
                (51, p["lease"])]

    def handle(self, data, addr):
        msg = dm.parse(data)
        kind = msg.get("type", 0)
        mac = msg["chaddr"]
        log("DHCP", "RX", f"{dm.MSGNAME.get(kind, kind)} from {mac} "
                          f"(xid 0x{msg['xid']:08x})")
        log("DHCP", "**", "decoded packet:")
        print(dm.describe(msg))

        if kind == dm.DISCOVER:
            ip = self._free_address(mac)
            if ip is None:
                log("DHCP", "**", "pool exhausted - no OFFER sent")
                return
            self.offered[mac] = ip
            reply = dm.build(dm.BOOTREPLY, msg["xid"], mac, yiaddr=ip,
                             siaddr=self.host,
                             options=self._common_options(dm.OFFER))
            log("DHCP", "TX", f"DHCPOFFER {ip} to {mac}")
            log("DHCP", "**", "offer bytes on the wire (first 160):")
            print(hexdump(reply))
            self.sock.sendto(reply, addr)

        elif kind == dm.REQUEST:
            wanted = msg["options"].get(50)
            wanted = dm.b2ip(wanted) if wanted else msg["ciaddr"]
            promised = self.offered.get(mac) or self.leases.get(mac)
            if promised and wanted in (promised, "0.0.0.0"):
                ip = promised
                self.leases[mac] = ip
                self.offered.pop(mac, None)
                reply = dm.build(dm.BOOTREPLY, msg["xid"], mac, yiaddr=ip,
                                 siaddr=self.host,
                                 options=self._common_options(dm.ACK))
                log("DHCP", "TX", f"DHCPACK {ip} to {mac}, "
                                  f"lease {config.DHCP_POOL['lease']}s")
                self.sock.sendto(reply, addr)
            else:
                reply = dm.build(dm.BOOTREPLY, msg["xid"], mac,
                                 options=[(53, dm.NAK), (54, self.host)])
                log("DHCP", "TX", f"DHCPNAK to {mac} - {wanted} was never offered")
                self.sock.sendto(reply, addr)

        elif kind == dm.RELEASE:
            ip = self.leases.pop(mac, None)
            self.offered.pop(mac, None)
            log("DHCP", "**", f"DHCPRELEASE - {ip} returned to the pool")

        elif kind == dm.INFORM:
            reply = dm.build(dm.BOOTREPLY, msg["xid"], mac,
                             options=self._common_options(dm.ACK))
            log("DHCP", "TX", "DHCPACK (parameters only, no address)")
            self.sock.sendto(reply, addr)

    def bindings(self):
        return dict(self.leases)

    def stop(self):
        self.running = False
        t = getattr(self, "_thread", None)
        if t is not None and t is not threading.current_thread():
            t.join(1.5)
        try: self.sock.close()
        except (OSError, AttributeError): pass
        log("DHCP", "**", "server stopped")

    def serve_forever(self):
        self.start()
        try:
            while True:
                threading.Event().wait(1)
        except KeyboardInterrupt:
            self.stop()


if __name__ == "__main__":
    DHCPServer().serve_forever()
