"""
SMTP client (a Mail User Agent) - composes and submits mail on raw sockets.
"""

import socket, email.utils
import config
from common import log, recv_line


class SMTPClient:
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.connect((config.HOST, config.port("SMTP")))
        self.reply()

    def reply(self, multi=True):
        lines = []
        while True:
            line = recv_line(self.s)
            log("SMTP", "RX", line)
            lines.append(line)
            if len(line) < 4 or line[3] != "-":
                break
        return lines[-1]

    def cmd(self, text, expect=None):
        log("SMTP", "TX", text)
        self.s.sendall(text.encode() + b"\r\n")
        r = self.reply()
        if expect and not r.startswith(str(expect)):
            log("SMTP", "**", f"unexpected reply (wanted {expect})")
        return r

    def send_mail(self, sender, rcpt, subject, body):
        self.cmd(f"EHLO client.{config.MAIL_DOMAIN}", 250)
        self.cmd(f"MAIL FROM:<{sender}>", 250)
        self.cmd(f"RCPT TO:<{rcpt}>", 250)
        self.cmd("DATA", 354)
        msg = (f"From: <{sender}>\r\n"
               f"To: <{rcpt}>\r\n"
               f"Subject: {subject}\r\n"
               f"Date: {email.utils.formatdate()}\r\n"
               f"Message-ID: {email.utils.make_msgid(domain=config.MAIL_DOMAIN)}\r\n"
               f"MIME-Version: 1.0\r\n"
               f"Content-Type: text/plain; charset=utf-8\r\n"
               f"\r\n"
               f"{body}")
        for line in msg.split("\r\n"):
            stuffed = ("." + line) if line.startswith(".") else line
            self.s.sendall(stuffed.encode() + b"\r\n")
        log("SMTP", "TX", f"<{len(msg)} byte message, then the terminating '.'>")
        self.s.sendall(b".\r\n")
        return self.reply()

    def quit(self):
        self.cmd("QUIT", 221)
        self.s.close()


def demo():
    log("SMTP", "**", "=== 1. user1 sends mail to user2 ===")
    c = SMTPClient()
    c.send_mail(f"user1@{config.MAIL_DOMAIN}", f"user2@{config.MAIL_DOMAIN}",
                "Application Layer project",
                "Hello user2,\r\n\r\n"
                "This message travelled over a hand-written SMTP implementation\r\n"
                "and will be collected over a hand-written POP3 implementation.\r\n\r\n"
                "-- user1")
    c.quit()

    log("SMTP", "**", "=== 2. a second message, and VRFY ===")
    c = SMTPClient()
    c.cmd("HELO client", 250)
    c.cmd(f"VRFY user2", 250)
    c.cmd(f"VRFY ghost", 550)
    c.s.close()

    c = SMTPClient()
    c.send_mail(f"user2@{config.MAIL_DOMAIN}", f"user1@{config.MAIL_DOMAIN}",
                "Re: Application Layer project",
                "Got it. The SMTP/POP3 pair works end to end.\r\n-- user2")
    c.quit()

    log("SMTP", "**", "=== 3. rejected recipient (550) ===")
    c = SMTPClient()
    c.cmd("HELO client", 250)
    c.cmd(f"MAIL FROM:<user1@{config.MAIL_DOMAIN}>", 250)
    c.cmd("RCPT TO:<nobody@cnclab.local>", 550)
    c.quit()


if __name__ == "__main__":
    demo()
