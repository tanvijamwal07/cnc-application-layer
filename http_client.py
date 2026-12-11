"""
HTTP/1.1 client written on raw sockets - no http.client, no requests.

Demonstrates GET (200), GET (404), HEAD and POST with a form body.
"""

import socket, sys
import config
from common import log, hexdump


def request(method="GET", path="/", body=None, show_hex=False):
    host, port = config.HOST, config.port("HTTP")
    req = f"{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
    req += "User-Agent: CNC-AppLayer-Client/1.0\r\nAccept: */*\r\n"
    if body is not None:
        req += ("Content-Type: application/x-www-form-urlencoded\r\n"
                f"Content-Length: {len(body)}\r\n")
    req += "Connection: close\r\n\r\n"
    if body is not None:
        req += body

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((host, port))
    for line in req.split("\r\n"):
        if line:
            log("HTTP", "TX", line)
    s.sendall(req.encode())

    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()

    if show_hex:
        log("HTTP", "**", "first bytes of the response on the wire:")
        print(hexdump(data))

    head, _, payload = data.partition(b"\r\n\r\n")
    for line in head.decode("utf-8", "replace").split("\r\n"):
        log("HTTP", "RX", line)
    status = head.split(b"\r\n")[0].decode()
    log("HTTP", "**", f"body: {len(payload)} bytes")
    if payload[:1] == b"<":
        log("HTTP", "RX", payload.decode("utf-8", "replace")[:300])
    return status, payload


def demo():
    log("HTTP", "**", "=== 1. GET an existing page ===")
    request("GET", "/index.html", show_hex=True)
    log("HTTP", "**", "=== 2. GET a page that does not exist (404) ===")
    request("GET", "/missing.html")
    log("HTTP", "**", "=== 3. HEAD - headers only, no body ===")
    request("HEAD", "/index.html")
    log("HTTP", "**", "=== 4. POST a form ===")
    request("POST", "/submit", body="name=Harsh&roll=24bcs026&layer=application")


if __name__ == "__main__":
    demo()
