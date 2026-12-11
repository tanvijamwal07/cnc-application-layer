# NetLayer Lab — Application Layer: Implementation of the Layer and its Protocols

**Course:** Computer Network and Communications (CNC), Semester V
**Supervisor:** Dr. Ajay Kaul
**Institution:** Shri Mata Vaishno Devi University, School of Computer Science and Engineering
**Layer chosen:** Application Layer (OSI layer 7 / TCP/IP application layer)

**Group:** Nikhil Kumar (24BCS050) · Rimjhim Kri Gupta (24BCS058) · Harsh Bardhan Lal (24BCS026) ·
Tanvi Jamwal (24BCS084) · Alok Kumar (24BCS008) · Kingshuk Roy (24BCS036) · Shubham Saini (24BCS074) ·
Subham Prasad (24BCS080) · Srishti Jaiswal (24BCS079) · Kshitij Kumar Singh (24BCS039)

---

## What this project is

Twelve application-layer protocols running as real servers and clients on local TCP and UDP sockets,
plus a desktop application (the *Application Layer Studio*) that drives, visualises and analyses them.

| # | Protocol | Transport | Lab port | Standard port | Implementation |
|---|---|---|---|---|---|
| 1 | HTTP | TCP | 8080 | 80 | raw sockets |
| 2 | DNS | UDP | 5300 | 53 | raw sockets, binary codec |
| 3 | FTP | TCP | 2121 | 21 | raw sockets, active **and** passive |
| 4 | SMTP | TCP | 2525 | 25 | raw sockets |
| 5 | POP3 | TCP | 1110 | 110 | raw sockets |
| 6 | TELNET | TCP | 2323 | 23 | raw sockets, option negotiation |
| 7 | DHCP | UDP | 6767 | 67 / 68 | raw sockets, binary codec |
| 8 | HTTPS | TCP + TLS | 8443 | 443 | the HTTP server inside `ssl` |
| 9 | FTPS (explicit) | TCP + TLS | 2122 | 21 | the FTP server + `AUTH TLS`, `PBSZ`, `PROT P` |
| 10 | SSH | TCP + SSH | 2222 | 22 | Paramiko transport, simulated router CLI |
| 11 | IMAP (read-only) | TCP | 1143 | 143 | raw sockets |
| 12 | IMAPS (read-only) | TCP + TLS | 1993 | 993 | the IMAP server inside `ssl` |

The first seven are written directly on Berkeley sockets with the standard library (no `http.client`,
`ftplib`, `smtplib`, `poplib`, `dnspython` or `telnetlib` in any server or in the command-line clients).
SMTP, POP3, IMAP and IMAPS interoperate through the same mailbox files: a message sent over SMTP is
genuinely read back over POP3, IMAP and IMAPS.

Plaintext protocols are bound to the loopback interface only. The Telnet and SSH "routers" are
**simulated** command tables; nothing is ever executed on the host operating system.

---

## Quick start

Python 3.9 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe netlayer_gui.py                     # desktop application
.\.venv\Scripts\python.exe -m unittest discover -s tests -v    # 23 regression tests
```

On Linux / macOS use `.venv/bin/python`. The GUI needs Tk (`sudo apt install python3-tk` on Debian/Ubuntu).
`launch.ps1` does the whole sequence on Windows.

### Command-line demonstrations

```
python run_all.py                  all twelve demonstrations, transcripts written to transcripts/
python run_all.py http dns ssh     only the named protocols
python run_all.py --classic        only the seven plain-socket protocols
python run_all.py --servers        start every server and leave them running
python run_all.py --reset-demo     clear mailboxes and uploaded files first
python dns_client.py www.cnclab.local A
python telnet_client.py -i         interactive Telnet session
```

With `--servers` running, independent tools can talk to the servers, which is the strongest check of
correctness: `curl http://127.0.0.1:8080/`, `curl --cacert certs/lab_cert.pem https://localhost:8443/`,
Windows `ftp.exe` (active mode), Node's `dns.Resolver` pointed at `127.0.0.1:5300`.

> Do not start the GUI and `run_all.py --servers` at the same time: they use the same ports.
> Close the GUI before running the tests for the same reason.

---

## The desktop application

`netlayer_gui.py` — CustomTkinter, dark theme, 1340 × 860.

* **Overview** — server start / stop, twelve protocol tiles with live status, combined event log, "Run all demos".
* **One page per protocol** — request form, one-click example presets (including error cases such as 404,
  NXDOMAIN, wrong password, directory traversal), response viewer with timing and copy button, and a live,
  colour-coded, searchable log restricted to that protocol.
* **Event timeline** — one lane per protocol; TX ticks point up, RX ticks point down; pause / resume and window size.
* **OSI explorer** — one message followed down the stack with true header sizes (Ethernet, IPv4, TCP / UDP, TLS record).
* **Analytics** — SQLite event history (metadata only), per-protocol chart, CSV export, and an offline
  `.pcap` inspector with a built-in synthetic sample.
* **Protocol reference** — ports, transport, specification, service model and security of every protocol.

All network work runs in background threads; the window never blocks. Servers start automatically the first
time an operation needs them. Log CSV exports neutralise spreadsheet formula injection.

---

## Layout

```
config.py            ports, zone file, DHCP pool, demonstration accounts
common.py            threaded TCP server base, event log, hex dump
protocol_info.py     reference data used by the GUI
http_*.py  dns_*.py  ftp_*.py  smtp_*.py  pop3_*.py  telnet_*.py  dhcp_*.py   servers and clients
dns_message.py  dhcp_message.py      binary message codecs
secure_lab.py        HTTPS and explicit FTPS (TLS, local certificate)
mail_ssh_lab.py      SSH, IMAP and IMAPS
secure_demos.py      command-line demonstrations of the five secure and mail-access protocols
interactive_clients.py   configurable client operations used by the GUI
run_all.py           start everything, run demonstrations, capture transcripts
netlayer_gui.py  gui_theme.py  gui_widgets.py  workspaces.py  visual_lab.py     desktop application
analytics_lab.py     SQLite store and pcap reader (no GUI code)
tests/               23 regression tests
www/  ftproot/  maildir/  certs/     service data (certs/ is generated on first use)
transcripts/         captured protocol dialogues
docs/                project report
```

---

## Security notes and limits

* `config.py` holds fixed demonstration accounts (`student` / `cnc2026`, `user1` and `user2` / `1234`,
  `admin` / `cisco123`). They are lab fixtures, not credentials for any real system.
* The TLS certificate and SSH host key are generated into `certs/` on first run. The clients verify them
  (certificate chain and host name for TLS, a pinned host key for SSH). **Never commit or reuse `certs/`.**
* HTTP / FTP / SMTP / POP3 / Telnet / IMAP send credentials in clear text by design (that is what the secure
  variants demonstrate). They accept connections from the loopback address only.
* Implementations are bounded educational subsets: DNS is authoritative for a local zone, DHCP does not
  change a real adapter, IMAP is read-only, HTTP has no keep-alive. They are not claimed to be RFC-complete.
* Timeline and analytics count **application log events**, not packets. The pcap inspector reads files only;
  it never captures traffic and cannot decrypt TLS.
