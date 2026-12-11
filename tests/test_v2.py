"""
Regression tests for the secure and mail-access additions.  They start the real servers on the
laboratory ports, so close the GUI / any running server first:

    python -m unittest discover -s tests -v
"""
import os, sys, ssl, socket, tempfile, unittest, ftplib, imaplib, sqlite3
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config, common
import interactive_clients as ic
import analytics_lab as an


class AnalyticsTests(unittest.TestCase):
    def test_store_deduplicates_and_summarises(self):
        store = an.EventStore(":memory:", session="s1")
        ev = [{"id": 1, "date": "2026-12-11", "timestamp": "10:00:00.000", "protocol": "HTTP", "direction": "TX"},
              {"id": 2, "date": "2026-12-11", "timestamp": "10:00:00.001", "protocol": "HTTP", "direction": "RX"}]
        self.assertEqual(store.add(ev), 2)
        self.assertEqual(store.add(ev), 0)                 # same (session, id): ignored
        self.assertEqual(store.summary()["HTTP"]["TX"], 1)
        self.assertEqual(len(store.rows("HTTP", "RX")), 1)

    def test_store_keeps_no_message_text(self):
        store = an.EventStore(":memory:", session="s2")
        store.add([{"id": 1, "date": "d", "timestamp": "t", "protocol": "SMTP", "direction": "TX",
                    "message": "SECRET BODY"}])
        cols = [r[1] for r in store.db.execute("PRAGMA table_info(events)")]
        self.assertNotIn("message", cols)

    def test_csv_formula_injection_is_neutralised(self):
        self.assertEqual(an.csv_safe("=cmd()"), "'=cmd()")
        self.assertEqual(an.csv_safe("HTTP"), "HTTP")

    def test_pcap_sample_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            path = an.write_sample_pcap(os.path.join(d, "s.pcap"))
            res = an.read_pcap(path)
        self.assertEqual(len(res["packets"]), 5)
        self.assertEqual(res["protocols"]["TCP"], 2)
        self.assertEqual(res["packets"][2]["dport"], 5300)

    def test_pcap_rejects_garbage_and_pcapng(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "bad.pcap")
            with open(bad, "wb") as f: f.write(b"x" * 64)
            ng = os.path.join(d, "ng.pcap")
            with open(ng, "wb") as f: f.write(b"\x0a\x0d\x0d\x0a" + b"\0" * 40)
            with self.assertRaises(an.PcapError): an.read_pcap(bad)
            with self.assertRaises(an.PcapError): an.read_pcap(ng)


class LiveServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import run_all
        cls.mail = tempfile.TemporaryDirectory()
        cls.patch = patch.object(config, "MAILDIR", cls.mail.name)
        cls.patch.start()
        cls.servers = run_all.start_servers()
        ic.smtp_send("user1@cnclab.local", "user2@cnclab.local", "hello", "body text")

    @classmethod
    def tearDownClass(cls):
        for s in reversed(cls.servers):
            s.stop()
        cls.patch.stop(); cls.mail.cleanup()

    def test_https_verified_get(self):
        out = ic.https_request("GET", "/index.html")
        self.assertIn("200 OK", out); self.assertIn("certificate verified", out)

    def test_https_rejects_untrusted_client(self):
        ctx = ssl.create_default_context()                  # does not trust the lab certificate
        with socket.create_connection((config.HOST, config.port("HTTPS")), timeout=3) as raw:
            with self.assertRaises(ssl.SSLError):
                ctx.wrap_socket(raw, server_hostname=config.HOST)

    def test_ftps_listing_and_plain_login_refused(self):
        self.assertIn("PROT P", ic.ftps_operation("List", "student", "cnc2026", "", ""))
        with ftplib.FTP(timeout=3) as f:
            f.connect(config.HOST, config.port("FTPS"))
            with self.assertRaises(ftplib.error_perm):
                f.login("student", "cnc2026")

    def test_ftps_upload_download_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "up.txt")
            with open(src, "w") as f: f.write("secure payload")
            ic.ftps_operation("Upload", "student", "cnc2026", "ftps_test_upload.txt", src)
            dst = os.path.join(d, "down.txt")
            ic.ftps_operation("Download", "student", "cnc2026", "ftps_test_upload.txt", dst)
            with open(dst) as f: self.assertEqual(f.read(), "secure payload")
        os.remove(os.path.join(config.FTPROOT, "ftps_test_upload.txt"))

    def test_ftp_back_to_back_sessions_do_not_interfere(self):
        # regression: a finishing session once closed the socket of the next one
        for _ in range(15):
            self.assertIn("readme.txt", ic.ftp_operation("List", "student", "cnc2026", "Passive", "", ""))

    def test_ftp_active_mode_still_works(self):
        self.assertIn("readme.txt", ic.ftp_operation("List", "student", "cnc2026", "Active", "", ""))

    def test_ssh_command_and_errors(self):
        ok = ic.ssh_command("admin", "cisco123", "show ip route")
        self.assertIn("Exit status: 0", ok); self.assertIn("192.168.1.0/24", ok)
        self.assertIn("Exit status: 1", ic.ssh_command("admin", "cisco123", "format c:"))
        with self.assertRaises(Exception):
            ic.ssh_command("admin", "wrong", "show version")

    def test_imap_and_imaps_read_the_smtp_mailbox(self):
        self.assertIn("1 messages", ic.imap_operation("List", "user2", "1234", "1"))
        out = ic.imap_operation("Fetch", "user2", "1234", "1", tls=True)
        self.assertIn("Subject: hello", out); self.assertIn("IMAPS (TLS", out)
        self.assertIn("Return-Path: <user1@cnclab.local>\r\n", out.replace("\n", "\r\n").replace("\r\r", "\r"))

    def test_pop3_list_and_retrieve(self):
        self.assertIn("1 messages", ic.pop3_operation("List", "user2", "1234", "1"))
        self.assertIn("Subject: hello", ic.pop3_operation("Retrieve", "user2", "1234", "1"))
        with self.assertRaises(Exception):
            ic.pop3_operation("List", "user2", "wrong", "1")

    def test_imap_is_read_only(self):
        m = imaplib.IMAP4(config.HOST, config.port("IMAP"), timeout=3)
        m.login("user2", "1234"); m.select("INBOX", readonly=True)
        typ, _ = m.store("1", "+FLAGS", "\\Deleted")
        self.assertEqual(typ, "NO"); m.logout()

    def test_imap_rejects_bad_password(self):
        with self.assertRaises(imaplib.IMAP4.error):
            ic.imap_operation("List", "user2", "wrong", "1")

    def test_udp_server_restarts_on_same_port(self):
        from dns_server import DNSServer
        s = DNSServer(port=5399)                            # spare port: start, stop, rebind at once
        s.start(); s.stop()
        again = DNSServer(port=5399); again.start(); again.stop()


if __name__ == "__main__":
    unittest.main()
