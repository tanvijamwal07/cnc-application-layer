"""
SMTP server (RFC 5321) - mail SUBMISSION, the push half of e-mail.

Dialogue implemented:
    S: 220 greeting
    C: EHLO / HELO          S: 250 (EHLO lists extensions in a multi-line reply)
    C: MAIL FROM:<a@b>      S: 250  (envelope sender)
    C: RCPT TO:<c@d>        S: 250  (envelope recipient, repeatable)
    C: DATA                 S: 354  -> message, terminated by a lone "."
                            S: 250 queued
    C: QUIT                 S: 221

Delivered messages are written into maildir/<user>/ as .eml files, which the
POP3 server then serves - so the two protocols genuinely interoperate.
"""

import os, time, email.utils
import config
from common import TCPServer, log, recv_line, send_line


class SMTPServer(TCPServer):
    proto = "SMTP"

    def handle(self, conn, addr):
        env = {"from": None, "rcpt": [], "helo": None}
        send_line(conn, "SMTP",
                  f"220 {config.MAIL_DOMAIN} ESMTP CNC-AppLayer ready")

        while True:
            line = recv_line(conn)
            if not line:
                break
            log("SMTP", "RX", line)
            cmd = line.split(" ")[0].upper()

            if cmd == "EHLO":
                env["helo"] = line[5:].strip()
                for r in (f"250-{config.MAIL_DOMAIN} greets {env['helo']}",
                          "250-SIZE 10485760", "250-8BITMIME", "250 HELP"):
                    conn.sendall(r.encode() + b"\r\n")
                    log("SMTP", "TX", r)

            elif cmd == "HELO":
                env["helo"] = line[5:].strip()
                send_line(conn, "SMTP", f"250 {config.MAIL_DOMAIN}")

            elif cmd == "MAIL":
                env["from"] = self._addr(line)
                env["rcpt"] = []
                send_line(conn, "SMTP", f"250 2.1.0 Sender <{env['from']}> OK")

            elif cmd == "RCPT":
                who = self._addr(line)
                user = who.split("@")[0]
                if user not in config.MAIL_USERS:
                    send_line(conn, "SMTP",
                              f"550 5.1.1 <{who}>: no such mailbox here")
                    continue
                env["rcpt"].append(who)
                send_line(conn, "SMTP", f"250 2.1.5 Recipient <{who}> OK")

            elif cmd == "DATA":
                if not env["from"] or not env["rcpt"]:
                    send_line(conn, "SMTP", "503 5.5.1 Need MAIL FROM and RCPT TO first")
                    continue
                send_line(conn, "SMTP",
                          "354 Start mail input; end with <CRLF>.<CRLF>")
                body = []
                while True:
                    l = recv_line(conn)
                    if l == ".":
                        break
                    body.append(l[1:] if l.startswith("..") else l)  # un-stuff
                text = "\r\n".join(body)
                log("SMTP", "**", f"message body received, {len(text)} bytes, "
                                  f"{len(body)} lines")
                mid = self._deliver(env, text)
                send_line(conn, "SMTP", f"250 2.0.0 Ok: queued as {mid}")
                env["from"], env["rcpt"] = None, []

            elif cmd == "RSET":
                env["from"], env["rcpt"] = None, []
                send_line(conn, "SMTP", "250 2.0.0 Reset state")

            elif cmd == "VRFY":
                who = line[5:].strip().split("@")[0]
                if who in config.MAIL_USERS:
                    send_line(conn, "SMTP", f"250 <{who}@{config.MAIL_DOMAIN}>")
                else:
                    send_line(conn, "SMTP", "550 5.1.1 User unknown")

            elif cmd == "NOOP":
                send_line(conn, "SMTP", "250 2.0.0 OK")

            elif cmd == "QUIT":
                send_line(conn, "SMTP", "221 2.0.0 Bye")
                break

            else:
                send_line(conn, "SMTP", f"502 5.5.2 Command '{cmd}' not implemented")

    # --------------------------------------------------------------- store
    def _addr(self, line):
        part = line.partition(":")[2].strip()
        return part.split(" ")[0].strip("<>")

    def _deliver(self, env, text):
        mid = f"{int(time.time()*1000)}"
        for rcpt in env["rcpt"]:
            user = rcpt.split("@")[0]
            box = os.path.join(config.MAILDIR, user)
            os.makedirs(box, exist_ok=True)
            # prepend the trace header a real MTA adds
            full = (f"Return-Path: <{env['from']}>\r\n"
                    f"Received: from {env['helo']} by {config.MAIL_DOMAIN}\r\n"
                    f"        for <{rcpt}>; {email.utils.formatdate()}\r\n"
                    + text + "\r\n")
            path = os.path.join(box, f"{mid}.eml")
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(full)
            log("SMTP", "**", f"delivered to mailbox {user}/ as {mid}.eml")
        return mid

    @staticmethod
    def _unused():
        pass


if __name__ == "__main__":
    SMTPServer().serve_forever()
