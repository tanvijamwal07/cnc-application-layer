"""
FTP client on raw sockets.

Supports BOTH data-transfer modes:
  * passive (PASV) - we connect out to the port the server advertises
  * active  (PORT) - we listen, and tell the server to connect back to us
"""

import socket, os
import config
from common import log, recv_line


class FTPClient:
    def __init__(self, active=False):
        self.active = active          # True -> use PORT instead of PASV
        self.ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.ctrl.connect((config.HOST, config.port("FTP")))
        self.reply()

    def reply(self):
        line = recv_line(self.ctrl)
        log("FTP", "RX", line)
        return line

    def send(self, text, secret=False):
        log("FTP", "TX", "PASS ********" if secret else text)
        self.ctrl.sendall(text.encode() + b"\r\n")
        return self.reply()

    def pasv(self):
        """Parse 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)."""
        line = self.send("PASV")
        nums = line[line.find("(") + 1:line.find(")")].split(",")
        ip = ".".join(nums[:4])
        port = (int(nums[4]) << 8) + int(nums[5])
        log("FTP", "**", f"data channel will be {ip}:{port}")
        d = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        d.connect((ip, port))
        return d

    def port(self):
        """Active mode: we open the listening socket and announce it."""
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.bind((config.HOST, 0))
        ls.listen(1)
        ls.settimeout(5)
        ip, p = ls.getsockname()
        h = ip.replace(".", ",")
        self.send(f"PORT {h},{p >> 8},{p & 0xFF}")
        log("FTP", "**", f"active mode: server will connect back to {ip}:{p}")
        return ls

    def data_channel(self):
        """Set up the data connection in whichever mode is selected."""
        return self.port() if self.active else self.pasv()

    def data_accept(self, ch):
        """In active mode the socket must still be accepted after the command."""
        if self.active:
            d, addr = ch.accept()
            log("FTP", "**", f"server connected back from {addr[0]}:{addr[1]}")
            ch.close()
            return d
        return ch

    def login(self, user, pw):
        self.send(f"USER {user}")
        return self.send(f"PASS {pw}", secret=True)

    def listdir(self):
        ch = self.data_channel()
        self.send("LIST")
        d = self.data_accept(ch)
        body = b""
        while True:
            chunk = d.recv(4096)
            if not chunk:
                break
            body += chunk
        d.close()
        for l in body.decode().strip().split("\r\n"):
            log("FTP", "RX", "  " + l)
        self.reply()
        return body

    def retrieve(self, name, save_as=None):
        ch = self.data_channel()
        self.send(f"RETR {name}")
        d = self.data_accept(ch)
        body = b""
        while True:
            chunk = d.recv(4096)
            if not chunk:
                break
            body += chunk
        d.close()
        self.reply()
        log("FTP", "**", f"received {len(body)} bytes")
        for l in body.decode("utf-8", "replace").strip().split("\n")[:6]:
            log("FTP", "RX", "  | " + l)
        if save_as:
            with open(save_as, "wb") as f:
                f.write(body)
        return body

    def store(self, name, data):
        ch = self.data_channel()
        self.send(f"STOR {name}")
        d = self.data_accept(ch)
        d.sendall(data)
        d.close()
        self.reply()
        log("FTP", "**", f"uploaded {len(data)} bytes as {name}")

    def quit(self):
        self.send("QUIT")
        self.ctrl.close()


def demo():
    log("FTP", "**", "=== 1. connect and log in ===")
    c = FTPClient()
    c.login("student", config.FTP_USERS["student"])
    c.send("SYST")
    c.send("PWD")
    log("FTP", "**", "=== 2. directory listing over the data channel ===")
    c.listdir()
    log("FTP", "**", "=== 3. download a file ===")
    c.send("TYPE I")
    c.retrieve("readme.txt")
    log("FTP", "**", "=== 4. upload a file ===")
    c.store("uploaded_by_client.txt",
            b"Uploaded by ftp_client.py over the FTP data connection.\n"
            b"Application Layer project, CNC.\n")
    c.listdir()
    log("FTP", "**", "=== 5. a command that needs no data channel, then quit ===")
    c.send("NOOP")
    c.quit()

    log("FTP", "**", "=== 6. the SAME operations in ACTIVE mode (PORT) ===")
    log("FTP", "**", "in active mode WE listen and the SERVER connects back to us")
    a = FTPClient(active=True)
    a.login("student", config.FTP_USERS["student"])
    a.listdir()
    a.retrieve("router-config.txt")
    a.quit()


def demo_bad_login():
    log("FTP", "**", "=== authentication failure (530) ===")
    c = FTPClient()
    c.login("student", "wrongpassword")
    c.send("LIST")
    c.quit()


if __name__ == "__main__":
    demo()
