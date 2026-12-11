"""
DHCP client - performs the full DORA handshake and prints the lease.
"""

import socket, struct, sys
import config, dhcp_message as dm
from common import log, hexdump


class DHCPClient:
    def __init__(self, mac, hostname="PC"):
        self.mac = mac
        self.hostname = hostname
        self.xid = dm.new_xid()
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.s.settimeout(3)
        self.server = (config.HOST, config.port("DHCP"))

    def _send(self, pkt, label):
        log("DHCP", "TX", f"{label} from {self.mac} (xid 0x{self.xid:08x})")
        self.s.sendto(pkt, self.server)

    def _recv(self):
        try:
            data, _ = self.s.recvfrom(1024)
        except socket.timeout:
            log("DHCP", "**", "timed out waiting for the server")
            return None
        msg = dm.parse(data)
        if msg["xid"] != self.xid:
            log("DHCP", "**", "xid mismatch - not our transaction, ignored")
            return None
        return msg

    def discover(self):
        pkt = dm.build(dm.BOOTREQUEST, self.xid, self.mac,
                       options=[(53, dm.DISCOVER), (12, self.hostname),
                                (55, bytes([1, 3, 6, 51]))])
        log("DHCP", "**", "DISCOVER bytes on the wire (first 160):")
        print(hexdump(pkt))
        self._send(pkt, "DHCPDISCOVER (broadcast)")
        msg = self._recv()
        if msg:
            log("DHCP", "RX", f"DHCPOFFER  yiaddr={msg['yiaddr']}  "
                              f"server={dm.b2ip(msg['options'][54])}")
        return msg

    def request(self, offer):
        pkt = dm.build(dm.BOOTREQUEST, self.xid, self.mac,
                       options=[(53, dm.REQUEST), (12, self.hostname),
                                (50, offer["yiaddr"]),
                                (54, dm.b2ip(offer["options"][54]))])
        self._send(pkt, f"DHCPREQUEST for {offer['yiaddr']}")
        return self._recv()

    def release(self, ip):
        pkt = dm.build(dm.BOOTREQUEST, self.xid, self.mac, ciaddr=ip,
                       options=[(53, dm.RELEASE), (54, config.HOST)])
        self._send(pkt, f"DHCPRELEASE {ip}")

    def obtain(self):
        """The full DORA sequence."""
        offer = self.discover()
        if not offer:
            return None
        ack = self.request(offer)
        if not ack or ack.get("type") == dm.NAK:
            log("DHCP", "RX", "DHCPNAK - address refused")
            return None
        o = ack["options"]
        lease = {
            "ip":      ack["yiaddr"],
            "mask":    dm.b2ip(o[1]),
            "router":  dm.b2ip(o[3]),
            "dns":     dm.b2ip(o[6]),
            "lease":   struct.unpack("!I", o[51])[0],
            "server":  dm.b2ip(o[54]),
        }
        log("DHCP", "RX", "DHCPACK - lease granted")
        log("DHCP", "**", "--- ipconfig /all equivalent -------------------")
        log("DHCP", "**", f"   Host Name . . . . . : {self.hostname}")
        log("DHCP", "**", f"   Physical Address. . : {self.mac}")
        log("DHCP", "**", f"   DHCP Enabled. . . . : Yes")
        log("DHCP", "**", f"   IPv4 Address. . . . : {lease['ip']}")
        log("DHCP", "**", f"   Subnet Mask . . . . : {lease['mask']}")
        log("DHCP", "**", f"   Default Gateway . . : {lease['router']}")
        log("DHCP", "**", f"   DHCP Server . . . . : {lease['server']}")
        log("DHCP", "**", f"   DNS Servers . . . . : {lease['dns']}")
        log("DHCP", "**", f"   Lease Time. . . . . : {lease['lease']} seconds")
        log("DHCP", "**", "-----------------------------------------------")
        return lease

    def close(self):
        self.s.close()


def demo():
    log("DHCP", "**", "=== 1. first client performs DORA ===")
    c1 = DHCPClient("00:1a:2b:3c:4d:5e", "PC0")
    lease1 = c1.obtain()

    log("DHCP", "**", "=== 2. a second client gets the NEXT address ===")
    c2 = DHCPClient("00:1a:2b:3c:4d:5f", "PC1")
    lease2 = c2.obtain()

    log("DHCP", "**", "=== 3. the same client asks again - same lease back ===")
    c3 = DHCPClient("00:1a:2b:3c:4d:5e", "PC0")
    c3.obtain()

    log("DHCP", "**", "=== 4. requesting an address that was never offered -> NAK ===")
    c4 = DHCPClient("00:aa:bb:cc:dd:ee", "ROGUE")
    fake = {"yiaddr": "192.168.50.200",
            "options": {54: dm.ip2b(config.HOST)}}
    c4.request(fake)

    log("DHCP", "**", "=== 5. release the first address ===")
    if lease1:
        c1.release(lease1["ip"])
    for c in (c1, c2, c3, c4):
        c.close()


if __name__ == "__main__":
    demo()
