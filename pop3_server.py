"""
POP3 server (RFC 1939) - mailbox RETRIEVAL, the pull half of e-mail.

States:  AUTHORIZATION (USER/PASS)  ->  TRANSACTION (STAT/LIST/RETR/DELE)
         ->  UPDATE (on QUIT, messages marked DELE are actually removed)

Every reply begins with +OK or -ERR, which is the whole POP3 reply grammar.
"""

import os
import config
from common import TCPServer, log, recv_line, send_line


class POP3Server(TCPServer):
    proto = "POP3"

    def handle(self, conn, addr):
        user, auth, msgs, marked = None, False, [], set()
        send_line(conn, "POP3", f"+OK CNC-AppLayer POP3 server ready")

        while True:
            line = recv_line(conn)
            if not line:
                break
            log("POP3", "RX", line if not line.upper().startswith("PASS")
                else "PASS ********")
            cmd, _, arg = line.partition(" ")
            cmd, arg = cmd.upper(), arg.strip()

            if cmd == "USER":
                user = arg
                send_line(conn, "POP3", f"+OK mailbox {arg} - send PASS")

            elif cmd == "PASS":
                if config.MAIL_USERS.get(user) == arg:
                    auth = True
                    msgs = self._load(user)
                    total = sum(m[1] for m in msgs)
                    send_line(conn, "POP3",
                              f"+OK mailbox locked, {len(msgs)} messages ({total} octets)")
                else:
                    send_line(conn, "POP3", "-ERR invalid password")

            elif not auth:
                send_line(conn, "POP3", "-ERR authenticate first")

            elif cmd == "STAT":
                live = [m for i, m in enumerate(msgs, 1) if i not in marked]
                send_line(conn, "POP3",
                          f"+OK {len(live)} {sum(m[1] for m in live)}")

            elif cmd == "LIST":
                send_line(conn, "POP3", f"+OK scan listing follows")
                for i, (path, size) in enumerate(msgs, 1):
                    if i in marked:
                        continue
                    conn.sendall(f"{i} {size}\r\n".encode())
                    log("POP3", "TX", f"{i} {size}")
                conn.sendall(b".\r\n")
                log("POP3", "TX", ".")

            elif cmd == "RETR":
                n = int(arg) if arg.isdigit() else 0
                if not (1 <= n <= len(msgs)) or n in marked:
                    send_line(conn, "POP3", "-ERR no such message")
                    continue
                path, size = msgs[n - 1]
                with open(path, "r", encoding="utf-8") as f:
                    body = f.read()
                send_line(conn, "POP3", f"+OK {size} octets")
                for l in body.replace("\r\n", "\n").split("\n"):
                    stuffed = ("." + l) if l.startswith(".") else l
                    conn.sendall(stuffed.encode() + b"\r\n")
                conn.sendall(b".\r\n")
                log("POP3", "TX", f"<message {n}, {size} octets, terminated by '.'>")

            elif cmd == "DELE":
                n = int(arg) if arg.isdigit() else 0
                if 1 <= n <= len(msgs) and n not in marked:
                    marked.add(n)
                    send_line(conn, "POP3", f"+OK message {n} marked for deletion")
                else:
                    send_line(conn, "POP3", "-ERR no such message")

            elif cmd == "RSET":
                marked.clear()
                send_line(conn, "POP3", "+OK deletion marks cleared")

            elif cmd == "NOOP":
                send_line(conn, "POP3", "+OK")

            elif cmd == "QUIT":
                for n in marked:                      # UPDATE state
                    try:
                        os.remove(msgs[n - 1][0])
                        log("POP3", "**", f"deleted message {n} from the mailbox")
                    except OSError:
                        pass
                send_line(conn, "POP3", "+OK signing off")
                break

            else:
                send_line(conn, "POP3", f"-ERR unknown command '{cmd}'")

    def _load(self, user):
        box = os.path.join(config.MAILDIR, user)
        if not os.path.isdir(box):
            return []
        out = []
        for name in sorted(os.listdir(box)):
            if name.endswith(".eml"):
                p = os.path.join(box, name)
                out.append((p, os.path.getsize(p)))
        return out


if __name__ == "__main__":
    POP3Server().serve_forever()
