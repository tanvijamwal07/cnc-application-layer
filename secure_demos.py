"""
Client demonstrations for the five secure and mail-access protocols, in the same style as the
original seven (*_client.demo): numbered cases, logged through common.log so
that run_all.py can capture a transcript of each one.
"""
import os, tempfile
import config, common
import interactive_clients as ic
from common import log


def _case(proto, title):
    log(proto, "**", f"=== {title} ===")


def _show(proto, text, lines=6):
    for line in text.splitlines()[:lines]:
        log(proto, "**", "  " + line)


def demo_https():
    _case("HTTPS", "1. GET /index.html over TLS (certificate verified)")
    _show("HTTPS", ic.https_request("GET", "/index.html"), 8)
    _case("HTTPS", "2. GET a missing page - 404 travels inside TLS too")
    _show("HTTPS", ic.https_request("GET", "/nothing.html"), 2)
    _case("HTTPS", "3. POST a form over TLS")
    _show("HTTPS", ic.https_request("POST", "/submit", "name=Group&course=CNC"), 2)


def demo_ftps():
    _case("FTPS", "1. AUTH TLS, login, PBSZ 0 / PROT P, protected LIST")
    _show("FTPS", ic.ftps_operation("List", "student", "cnc2026", "", ""), 8)
    _case("FTPS", "2. Protected download of readme.txt")
    with tempfile.TemporaryDirectory() as d:
        _show("FTPS", ic.ftps_operation("Download", "student", "cnc2026", "readme.txt",
                                        os.path.join(d, "readme.txt")), 6)
    _case("FTPS", "3. Plain FTP login is refused: TLS is mandatory on this port")
    import ftplib
    try:
        with ftplib.FTP(timeout=5) as f:
            f.connect(config.HOST, config.port("FTPS")); f.login("student", "cnc2026")
    except ftplib.all_errors as e:
        log("FTPS", "**", f"  refused as expected: {e}")


def demo_ssh():
    _case("SSH", "1. show ip route over an encrypted channel (host key pinned)")
    _show("SSH", ic.ssh_command("admin", "cisco123", "show ip route"), 10)
    _case("SSH", "2. an unknown command returns exit status 1")
    _show("SSH", ic.ssh_command("admin", "cisco123", "format c:"), 4)
    _case("SSH", "3. a wrong password is rejected")
    try:
        ic.ssh_command("admin", "wrong", "show version")
    except Exception as e:
        log("SSH", "**", f"  rejected as expected: {e}")


def _seed_mail(n=3):
    for i in range(1, n + 1):
        ic.smtp_send("user1@" + config.MAIL_DOMAIN, "user2@" + config.MAIL_DOMAIN,
                     f"IMAP demo message {i}", f"Message {i} for the read-only IMAP demonstration.")


def demo_imap():
    _case("IMAP", "0. deliver three messages through SMTP first")
    _seed_mail()
    _case("IMAP", "1. CAPABILITY, LOGIN, SELECT (read-only), SEARCH ALL")
    _show("IMAP", ic.imap_operation("List", "user2", "1234", "1"), 4)
    _case("IMAP", "2. FETCH message 1 - the mail stays on the server")
    _show("IMAP", ic.imap_operation("Fetch", "user2", "1234", "1"), 12)


def demo_imaps():
    _case("IMAPS", "1. the same session inside implicit TLS")
    _show("IMAPS", ic.imap_operation("List", "user2", "1234", "1", tls=True), 4)
    _case("IMAPS", "2. FETCH over TLS")
    _show("IMAPS", ic.imap_operation("Fetch", "user2", "1234", "1", tls=True), 10)
