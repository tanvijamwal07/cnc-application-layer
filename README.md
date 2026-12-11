# NetLayer Lab

**Implementation of the Application Layer and its Protocols**

Computer Network and Communications (CSP-DC301), Shri Mata Vaishno Devi University, Katra
School of Computer Science and Engineering, B.Tech CSE, Semester V

NetLayer Lab implements twelve application-layer protocols from scratch on Berkeley sockets, using only local (loopback) connections. Each protocol has a matching server and client. A desktop application lets you run the servers, send requests and watch the real message exchange live.

## Protocols

| Protocol | Transport | Port | Notes |
|----------|-----------|------|-------|
| HTTP | TCP | 8080 | GET, HEAD, POST |
| DNS | UDP | 5300 | Binary messages, CNAME, NXDOMAIN |
| FTP | TCP | 2121 | Active and passive modes |
| SMTP | TCP | 2525 | Mail delivery to local mailboxes |
| POP3 | TCP | 1110 | Retrieve and delete mail |
| Telnet | TCP | 2323 | Option negotiation, simulated router CLI |
| DHCP | UDP | 6767 | DORA handshake, lease table |
| HTTPS | TCP + TLS | 8443 | Local self-signed certificate |
| FTPS | TCP + TLS | 2122 | Explicit (AUTH TLS) |
| SSH | TCP | 2222 | Paramiko, pinned host key |
| IMAP | TCP | 1143 | Read-only |
| IMAPS | TCP + TLS | 1993 | Implicit TLS |

Real standard ports are shown beside each lab port in the app. Non-standard ports are used so no administrator rights are needed.

## Features

- CustomTkinter desktop GUI with a dark theme and one workspace per protocol
- Live event log, timeline and protocol reference
- OSI encapsulation explorer
- SQLite-backed analytics with CSV export
- Offline pcap inspector
- 23 automated regression tests
- Captured dialogue transcripts for every protocol in `transcripts/`

## Requirements

- Python 3.9 or newer
- Windows, Linux or macOS
- Packages in `requirements.txt` (CustomTkinter, cryptography, Paramiko)

## Quick start (Windows PowerShell)

```powershell
git clone https://github.com/<your-username>/netlayer-lab.git
cd netlayer-lab
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python netlayer_gui.py
```

On Linux or macOS, activate with `source .venv/bin/activate` instead.

If PowerShell blocks the activation script, run this once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Command line

```powershell
python run_all.py              # start all twelve servers and run the demonstrations
python run_all.py --classic    # only the seven plain-socket protocols
```

Do not start the GUI and `run_all.py` servers at the same time, because they use the same ports.

## Run the tests

```powershell
python -m unittest discover -s tests
```

## Project structure

```
netlayer_gui.py        Desktop application
run_all.py             Command-line runner for all servers and demos
tests/                 Regression tests
transcripts/           Captured protocol dialogues
docs/                  Project report (PDF and Word)
requirements.txt       Python dependencies
launch.ps1             Windows launcher
build_windows.ps1      Optional Windows executable build (PyInstaller)
```

## Limitations

NetLayer Lab is an educational localhost system. It does not replace the operating system's network stack, it does not capture live packets, and its IMAP support is a read-only subset. The TLS certificate is generated locally and self-signed.

## Group members

| S No. | Name | Entry number |
|-------|------|--------------|
| 1 | Alok Kumar | 24BCS008 |
| 2 | Harsh Bardhan Lal | 24BCS026 |
| 3 | Kingshuk Roy | 24BCS036 |
| 4 | Kshitij Kumar Singh | 24BCS039 |
| 5 | Nikhil Kumar | 24BCS050 |
| 6 | Rimjhim Kri Gupta | 24BCS058 |
| 7 | Shubham Saini | 24BCS074 |
| 8 | Srishti Jaiswal | 24BCS079 |
| 9 | Subham Prasad | 24BCS080 |
| 10 | Tanvi Jamwal | 24BCS084 |

Submitted to: Dr. Ajay Kaul