"""
run_all.py - start every server, run every client demonstration, and save a
transcript of each protocol into transcripts/.

    python run_all.py              everything
    python run_all.py http dns     only the named protocols
    python run_all.py --servers    start the servers and leave them running
                                   (so you can drive them by hand)
    python run_all.py --classic    only the seven plain-socket protocols protocols
"""

import sys, os, io, time, contextlib, shutil
import config, common
from common import log

from http_server   import HTTPServer
from dns_server    import DNSServer
from ftp_server    import FTPServer
from smtp_server   import SMTPServer
from pop3_server   import POP3Server
from telnet_server import TelnetServer
from dhcp_server   import DHCPServer
from secure_lab    import HTTPSServer, FTPSServer
from mail_ssh_lab  import SSHServer, IMAPServer, IMAPSServer

import http_client, dns_client, ftp_client
import smtp_client, pop3_client, telnet_client, dhcp_client
import secure_demos

BANNER = r"""
===============================================================
   COMPUTER NETWORK AND COMMUNICATIONS  -  PROJECT
   OSI / TCP-IP  APPLICATION  LAYER  :  IMPLEMENTATION
   Twelve protocols: seven on raw Berkeley sockets + five secure variants
===============================================================
"""

DEMOS = [
    ("HTTP",   http_client.demo),
    ("DNS",    dns_client.demo),
    ("FTP",    ftp_client.demo),
    ("FTPBAD", ftp_client.demo_bad_login),
    ("SMTP",   smtp_client.demo),
    ("POP3",   pop3_client.demo),
    ("TELNET", telnet_client.demo),
    ("DHCP",   dhcp_client.demo),
    # ---- secure / mail-access variants ------------------------------
    ("HTTPS",  secure_demos.demo_https),
    ("FTPS",   secure_demos.demo_ftps),
    ("SSH",    secure_demos.demo_ssh),
    ("IMAP",   secure_demos.demo_imap),
    ("IMAPS",  secure_demos.demo_imaps),
]

# which server each demonstration talks to (FTPBAD uses the FTP server)
SERVER_FOR = {"FTPBAD": "FTP"}



def clean_state():
    """Reset mailboxes and uploaded files so every run starts identically."""
    if os.path.isdir(config.MAILDIR):
        shutil.rmtree(config.MAILDIR)
    os.makedirs(config.MAILDIR, exist_ok=True)
    stray = os.path.join(config.FTPROOT, "uploaded_by_client.txt")
    if os.path.exists(stray):
        os.remove(stray)


def make_servers(secure=True):
    servers = [HTTPServer(), DNSServer(), FTPServer(), SMTPServer(),
               POP3Server(), TelnetServer(), DHCPServer()]
    if secure:
        servers += [HTTPSServer(), FTPSServer(), SSHServer(), IMAPServer(), IMAPSServer()]
    return servers


def start_servers(secure=True):
    servers = make_servers(secure)
    started = []
    try:
        for s in servers:
            started.append(s)
            s.start()
    except Exception:
        for s in reversed(started):
            s.stop()
        raise
    time.sleep(0.3)
    return servers


def main():
    args = [a.lower() for a in sys.argv[1:]]
    common.ensure_dirs()
    if "--reset-demo" in args:
        clean_state()
    print(BANNER)

    print("Ports in use (real IANA port in brackets):")
    for name, (used, real, transport) in config.PORTS.items():
        print(f"   {name:<7} {transport:<8} {used:>5}   [{real}]")
    print()

    servers = start_servers(secure="--classic" not in args)

    if "--servers" in args:
        print("\nAll servers running.  Press Ctrl+C to stop.\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        for s in servers:
            s.stop()
        return

    wanted = [a for a in args if not a.startswith("-")]
    classic_only = "--classic" in args
    combined = io.StringIO()

    for name, fn in DEMOS:
        if wanted and name.lower() not in wanted:
            continue
        if classic_only and name in config.SECURE:
            continue
        header = ("\n" + "=" * 70 + f"\n   {name}  DEMONSTRATION\n" + "=" * 70)
        print(header)
        combined.write(header + "\n")
        buf = io.StringIO()
        with common.capture_logs(buf):
            try:
                fn()
            except Exception as e:
                log(name, "**", f"Demonstration failed: {e!r}")
        combined.write(buf.getvalue())
        path = os.path.join(config.TRANSCR, f"{name.lower()}.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(header + "\n" + buf.getvalue())
        time.sleep(0.2)

    with open(os.path.join(config.TRANSCR, "all_protocols.txt"), "w",
              encoding="utf-8") as f:
        f.write(BANNER + combined.getvalue())

    print("\n" + "=" * 70)
    print("   ALL DEMONSTRATIONS COMPLETE")
    print("=" * 70)
    print(f"Transcripts written to  {config.TRANSCR}")

    for s in servers:
        s.stop()


if __name__ == "__main__":
    main()
