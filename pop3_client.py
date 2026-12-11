"""
POP3 client - logs in, lists the mailbox and downloads messages.
"""

import socket
import config
from common import log, recv_line


class POP3Client:
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.connect((config.HOST, config.port("POP3")))
        log("POP3", "RX", recv_line(self.s))

    def cmd(self, text, secret=False):
        log("POP3", "TX", "PASS ********" if secret else text)
        self.s.sendall(text.encode() + b"\r\n")
        line = recv_line(self.s)
        log("POP3", "RX", line)
        return line

    def multiline(self):
        """Read until the lone '.' terminator."""
        out = []
        while True:
            line = recv_line(self.s)
            if line == ".":
                break
            out.append(line[1:] if line.startswith("..") else line)
        return out

    def login(self, user, pw):
        self.cmd(f"USER {user}")
        return self.cmd(f"PASS {pw}", secret=True)

    def list_messages(self):
        r = self.cmd("LIST")
        if r.startswith("+OK"):
            for l in self.multiline():
                log("POP3", "RX", "  " + l)

    def retrieve(self, n):
        r = self.cmd(f"RETR {n}")
        if not r.startswith("+OK"):
            return None
        body = self.multiline()
        log("POP3", "**", f"message {n}: {len(body)} lines")
        for l in body:
            log("POP3", "RX", "  | " + l)
        return "\n".join(body)

    def quit(self):
        self.cmd("QUIT")
        self.s.close()


def demo():
    log("POP3", "**", "=== 1. user2 collects the mail user1 sent ===")
    c = POP3Client()
    c.login("user2", config.MAIL_USERS["user2"])
    c.cmd("STAT")
    c.list_messages()
    c.retrieve(1)
    c.cmd("NOOP")
    c.quit()

    log("POP3", "**", "=== 2. wrong password is refused ===")
    c = POP3Client()
    c.login("user1", "badpassword")
    c.cmd("STAT")
    c.quit()

    log("POP3", "**", "=== 3. user1 reads the reply, then deletes it ===")
    c = POP3Client()
    c.login("user1", config.MAIL_USERS["user1"])
    c.cmd("STAT")
    c.retrieve(1)
    c.cmd("DELE 1")
    c.cmd("STAT")
    c.quit()
    log("POP3", "**", "mailbox updated on QUIT - the message is really gone")


if __name__ == "__main__":
    demo()
