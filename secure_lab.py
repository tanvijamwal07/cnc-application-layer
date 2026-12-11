"""
secure_lab.py - the TLS-protected variants: HTTPS and explicit FTPS.

HTTPS is HTTP carried inside a TLS session.  The HTTP server written for the
original project is reused unchanged: the only new code is the TLS wrapper
that is applied to every accepted TCP connection *before* the HTTP handler
sees it.  That is exactly the layering the course teaches - TLS sits between
TCP and the application protocol.

Explicit FTPS (RFC 4217) keeps FTP's ordinary control port and upgrades the
connection when the client sends  AUTH TLS .  The data connection is then
protected with  PBSZ 0 / PROT P .  FTPS is *not* SFTP, which is a different
protocol running over SSH.

A self-signed certificate for "localhost" / 127.0.0.1 is generated on first
use into certs/.  The client trusts exactly that certificate, so the TLS
handshake is genuinely verified (chain, validity period and host name) rather
than disabled.
"""

import datetime
import ipaddress
import os
import ssl

import config
from common import log
from http_server import HTTPServer
from ftp_server import FTPServer

CERT_FILE = os.path.join(config.CERTDIR, "lab_cert.pem")
KEY_FILE = os.path.join(config.CERTDIR, "lab_key.pem")


def ensure_certificate():
    """Create the local lab certificate once; return (cert_path, key_path)."""
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return CERT_FILE, KEY_FILE

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    os.makedirs(config.CERTDIR, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NetLayer Lab (SMVDU CNC)"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    with open(KEY_FILE, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    with open(CERT_FILE, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return CERT_FILE, KEY_FILE


def server_context():
    cert, key = ensure_certificate()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def client_context():
    """A client context that verifies the server against the lab certificate."""
    cert, _ = ensure_certificate()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cert)
    return ctx


# ----------------------------------------------------------------- HTTPS
class HTTPSServer(HTTPServer):
    """HTTP/1.1 over TLS - the HTTP code is inherited without change."""
    proto = "HTTPS"

    def start(self):
        self.ctx = server_context()
        super().start()

    def _safe_handle(self, conn, addr):
        try:
            conn = self.ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError) as e:
            log(self.proto, "**", f"TLS handshake with {addr[0]}:{addr[1]} failed: "
                                  f"{getattr(e, 'reason', None) or e}")
            try: conn.close()
            except OSError: pass
            return
        log(self.proto, "**", f"TLS established: {conn.version()} / {conn.cipher()[0]}")
        super()._safe_handle(conn, addr)


# ----------------------------------------------------------------- FTPS
class FTPSServer(FTPServer):
    """Explicit FTPS: plain control connection upgraded by AUTH TLS."""
    proto = "FTPS"
    require_tls = True

    def start(self):
        self.tls_context = server_context()
        super().start()


if __name__ == "__main__":
    import sys
    (FTPSServer if "ftps" in sys.argv[1:] else HTTPSServer)().serve_forever()
