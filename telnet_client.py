"""
TELNET client - performs option negotiation, logs in and runs commands.

Run with no arguments for the scripted demonstration, or with  -i  for a real
interactive session you can type into.
"""

import socket, sys, time
import config
from common import log

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT = {1: "ECHO", 3: "SUPPRESS-GO-AHEAD", 24: "TERMINAL-TYPE", 31: "NAWS"}
VERB = {251: "WILL", 252: "WONT", 253: "DO", 254: "DONT"}


def strip_iac(sock, data, reply=True):
    """Remove IAC sequences, answering each offer so negotiation completes."""
    out, i, answers = b"", 0, []
    while i < len(data):
        if data[i] == IAC and i + 2 < len(data):
            verb, opt = data[i + 1], data[i + 2]
            if verb in VERB:
                log("TELNET", "RX", f"IAC {VERB[verb]} {OPT.get(opt, opt)}")
                # refuse everything except ECHO and SGA from the server
                if verb == WILL:
                    answers.append(bytes([IAC, DO if opt in (1, 3) else DONT, opt]))
                elif verb == DO:
                    answers.append(bytes([IAC, WONT, opt]))
            i += 3
            continue
        out += data[i:i + 1]
        i += 1
    if reply and answers:
        sock.sendall(b"".join(answers))
        for a in answers:
            log("TELNET", "TX", f"IAC {VERB[a[1]]} {OPT.get(a[2], a[2])}")
    return out


def read(sock, wait=0.4):
    sock.settimeout(wait)
    data = b""
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    return strip_iac(sock, data)


def show(data):
    text = data.decode("ascii", "replace")
    for line in text.replace("\r", "").split("\n"):
        if line.strip():
            log("TELNET", "RX", line)


def demo():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((config.HOST, config.port("TELNET")))
    log("TELNET", "**", "=== 1. connect and negotiate options ===")
    show(read(s, 0.6))

    log("TELNET", "**", "=== 2. log in ===")
    s.sendall(b"admin\r\n"); log("TELNET", "TX", "admin")
    show(read(s))
    s.sendall(config.CLI_USERS["admin"].encode() + b"\r\n")
    log("TELNET", "TX", "********")
    show(read(s))

    log("TELNET", "**", "=== 3. run commands on the remote device ===")
    for cmd in ("show ip interface brief",
                "show ip route",
                "show run",
                "enable",
                "show run",
                "ping 192.168.2.254",
                "show users",
                "frobnicate"):
        s.sendall(cmd.encode() + b"\r\n")
        log("TELNET", "TX", cmd)
        show(read(s))

    log("TELNET", "**", "=== 4. close the session ===")
    s.sendall(b"exit\r\n"); log("TELNET", "TX", "exit")
    show(read(s))
    s.close()


def interactive():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((config.HOST, config.port("TELNET")))
    print(read(s, 0.6).decode("ascii", "replace"), end="", flush=True)
    try:
        while True:
            line = input()
            s.sendall(line.encode() + b"\r\n")
            data = read(s)
            if not data:
                break
            print(data.decode("ascii", "replace"), end="", flush=True)
    except (EOFError, KeyboardInterrupt):
        pass
    s.close()


if __name__ == "__main__":
    interactive() if "-i" in sys.argv else demo()
