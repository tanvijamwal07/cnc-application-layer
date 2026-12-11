"""Bounded raw socket requests for the local teaching laboratory."""
import socket, time, secrets, re
import config, common, dns_message as dm


def http_request(method, path, body=''):
    if method not in ('GET','HEAD','POST') or not path.startswith('/') or any(ord(c)<=32 or ord(c)>=127 for c in path):
        raise ValueError('Use GET, HEAD or POST and an ASCII path beginning with / (URL-encode spaces).')
    payload=body.encode('utf-8') if method=='POST' else b''
    if len(payload)>1048576: raise ValueError('Body exceeds 1 MiB')
    headers=f'{method} {path} HTTP/1.1\r\nHost: {config.HOST}:{config.port("HTTP")}\r\nConnection: close\r\n'
    if method=='POST': headers+=f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(payload)}\r\n'
    wire=headers.encode('ascii')+b'\r\n'+payload
    start=time.monotonic(); data=bytearray()
    with socket.create_connection((config.HOST,config.port('HTTP')),timeout=5) as s:
        common.log('HTTP','TX',headers); s.sendall(wire)
        while True:
            if time.monotonic()-start>10: raise TimeoutError('HTTP deadline exceeded')
            chunk=s.recv(8192)
            if not chunk: break
            data.extend(chunk)
            if len(data)>2097152: raise ValueError('Response exceeds 2 MiB')
    head,sep,content=bytes(data).partition(b'\r\n\r\n')
    if not sep or not head.startswith(b'HTTP/'): raise ValueError('Invalid HTTP response')
    text=head.decode('iso-8859-1'); common.log('HTTP','RX',text)
    return f'{text.splitlines()[0]} | {(time.monotonic()-start)*1000:.2f} ms | {len(content)} body bytes\n\n{text}\n\n{content.decode("utf-8","replace")}'


def dns_lookup(name, kind):
    name=name.strip().rstrip('.').lower()
    if kind not in ('A','CNAME') or len(name)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in name.split('.')):
        raise ValueError('Enter a valid ASCII domain and A or CNAME.')
    name+='.'; ident=secrets.randbelow(65536); query=dm.build_query(ident,name,kind)
    start=time.monotonic()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(3); s.connect((config.HOST,config.port('DNS')))
        common.log('DNS','TX',f'{name} {kind} id={ident}'); s.send(query); data=s.recv(512)
    hdr=dm.parse_header(data)
    if hdr['id']!=ident or not hdr['qr'] or hdr['tc'] or hdr['qdcount']!=1: raise ValueError('Invalid DNS response')
    q,t,c,offset=dm.parse_question(data)
    if (q.lower(),t,c)!=(name,dm.TYPE[kind],1): raise ValueError('DNS question mismatch')
    lines=[f'{dm.RCODE.get(hdr["rcode"],hdr["rcode"])} | {(time.monotonic()-start)*1000:.2f} ms | {len(data)} bytes',f'Authoritative: {bool(hdr["aa"])} | Answers: {hdr["ancount"]}']
    for _ in range(hdr['ancount']):
        rr,offset=dm.parse_rr(data,offset); lines.append(f'{rr["name"]}  {rr["ttl"]}  IN  {rr["type"]}  {rr["value"]}')
    common.log('DNS','RX','\n'.join(lines)); return '\n'.join(lines)+'\n\nWire response (first 160 bytes):\n'+common.hexdump(data)

# Standard-library clients interoperate with the existing hand-written servers.
import ftplib, smtplib, poplib, hashlib, os
from email.message import EmailMessage
from pathlib import Path

def clean_field(value):
    if not value or any(c in value for c in '\r\n\x00'): raise ValueError('Invalid or empty field')
    return value

def ftp_operation(action,user,password,mode,remote,local):
    clean_field(user); clean_field(password)
    if action != 'List': clean_field(remote)
    start=time.monotonic()
    with ftplib.FTP(timeout=8) as f:
        f.connect(config.HOST,config.port('FTP')); f.login(user,password); f.set_pasv(mode=='Passive')
        if action=='List':
            lines=[]; f.retrlines('LIST',lines.append); return '\n'.join(lines) or '(empty directory)'
        if action=='Upload':
            if Path(local).stat().st_size>10*1024*1024: raise ValueError('File exceeds 10 MiB')
            data=Path(local).read_bytes()
            import io
            reply=f.storbinary('STOR '+remote,io.BytesIO(data))
        elif action=='Download':
            buf=bytearray()
            def receive(chunk):
                buf.extend(chunk)
                if len(buf)>10*1024*1024: raise ValueError('File exceeds 10 MiB')
            reply=f.retrbinary('RETR '+remote,receive); data=bytes(buf); Path(local).write_bytes(data)
        else: raise ValueError('Unknown FTP operation')
        return f'{reply}\n{len(data)} bytes | {(time.monotonic()-start)*1000:.1f} ms\nSHA-256: {hashlib.sha256(data).hexdigest()}'

def smtp_send(sender,recipient,subject,body):
    for address in (sender,recipient):
        clean_field(address)
        if address not in [u+'@'+config.MAIL_DOMAIN for u in config.MAIL_USERS]: raise ValueError('Use a local laboratory mailbox address')
    clean_field(subject)
    if len(body.encode())>32000: raise ValueError('Message exceeds 32 KB')
    msg=EmailMessage(); msg['From']=sender; msg['To']=recipient; msg['Subject']=subject; msg.set_content(body)
    with smtplib.SMTP(config.HOST,config.port('SMTP'),timeout=8) as s:
        refused=s.send_message(msg)
        if refused: raise ValueError(str(refused))
    return 'SMTP accepted message for '+recipient+'\nOpen POP3 to retrieve it.'

def pop3_operation(action,user,password,number):
    clean_field(user); clean_field(password)
    p=poplib.POP3(config.HOST,config.port('POP3'),timeout=8)       # poplib.POP3 is not a context manager
    try:
        p.user(user); p.pass_(password)
        if action=='List':
            count,size=p.stat(); _,lines,_=p.list(); return f'{count} messages | {size} bytes\nMessage number / size\n'+'\n'.join(x.decode('ascii','replace') for x in lines)
        n=int(number)
        if n<1: raise ValueError('Message number must be positive')
        _,lines,size=p.retr(n); return f'{size} bytes\n\n'+b'\n'.join(lines).decode('utf-8','replace')
    finally:
        try: p.quit()
        except Exception: pass


def telnet_commands(username, password, commands):
    import socket, telnet_client as tc, config
    if any('\r' in v or '\n' in v for v in (username,password)):
        raise ValueError('Invalid credentials')
    lines=[x.strip() for x in commands.splitlines() if x.strip()]
    if len(lines)>12 or any(len(x)>256 for x in lines):
        raise ValueError('Maximum 12 commands, 256 characters each')
    output=[]
    with socket.create_connection((config.HOST,config.port('TELNET')),timeout=3) as s:
        def read(wait=.4):
            data=tc.read(s,wait); tc.show(data); text=data.decode('ascii','replace'); output.append(text); return text
        def send(value): s.sendall(value.encode('ascii')+b'\r\n')
        read(.6); send(username); read(); send(password)
        if not read().strip().endswith(('R1>','R1#')): raise ValueError('Telnet authentication failed')
        for cmd in lines:
            send(cmd); text=read()
            if cmd.lower() in ('exit','logout') or 'Connection closed' in text: break
        else: send('exit'); read()
    return '\n'.join(output)


def dhcp_operation(action, mac, hostname, ip=''):
    import re, ipaddress, dhcp_client
    if not re.fullmatch(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}',mac): raise ValueError('Use MAC format 00:1a:2b:3c:4d:60')
    if not re.fullmatch(r'[A-Za-z0-9-]{1,63}',hostname): raise ValueError('Invalid hostname')
    c=dhcp_client.DHCPClient(mac.lower(),hostname)
    try:
        if action=='Release':
            c.release(str(ipaddress.IPv4Address(ip))); return 'DHCPRELEASE sent (no acknowledgement expected).'
        lease=c.obtain()
        if not lease: raise RuntimeError('No lease granted')
        return '\n'.join(f'{k}: {v}' for k,v in lease.items())
    finally: c.close()


# =========================================================== secure clients
def https_request(method, path, body=''):
    """HTTP over TLS.  The certificate chain and host name ARE verified."""
    import ssl, secure_lab
    if method not in ('GET','HEAD','POST') or not path.startswith('/') or any(ord(c)<=32 or ord(c)>=127 for c in path):
        raise ValueError('Use GET, HEAD or POST and an ASCII path beginning with / (URL-encode spaces).')
    payload=body.encode('utf-8') if method=='POST' else b''
    head=f'{method} {path} HTTP/1.1\r\nHost: {config.HOST}:{config.port("HTTPS")}\r\nConnection: close\r\n'
    if method=='POST': head+=f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(payload)}\r\n'
    start=time.monotonic(); data=bytearray()
    ctx=secure_lab.client_context()
    with socket.create_connection((config.HOST,config.port('HTTPS')),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname=config.HOST) as s:
            tls=f'{s.version()} / {s.cipher()[0]}'; cert=s.getpeercert()
            subject=dict(x[0] for x in cert['subject']).get('commonName','?')
            common.log('HTTPS','TX',head); s.sendall(head.encode('ascii')+b'\r\n'+payload)
            while True:
                chunk=s.recv(8192)
                if not chunk: break
                data.extend(chunk)
                if len(data)>2097152: raise ValueError('Response exceeds 2 MiB')
    h,sep,content=bytes(data).partition(b'\r\n\r\n')
    if not sep: raise ValueError('Invalid HTTPS response')
    text=h.decode('iso-8859-1'); common.log('HTTPS','RX',text.splitlines()[0]+f'; verified {tls}')
    return (f'{text.splitlines()[0]} | {(time.monotonic()-start)*1000:.1f} ms | {len(content)} body bytes\n'
            f'TLS: {tls} | certificate verified (CN={subject}, valid until {cert["notAfter"]})\n\n{text}\n\n{content.decode("utf-8","replace")}')


def ftps_operation(action,user,password,remote,local):
    """Explicit FTPS: AUTH TLS, then PBSZ 0 / PROT P protects the data channel."""
    import ssl, io, secure_lab
    clean_field(user); clean_field(password)
    if action!='List': clean_field(remote)
    start=time.monotonic()
    with ftplib.FTP_TLS(context=secure_lab.client_context(),timeout=8) as f:
        f.connect(config.HOST,config.port('FTPS')); f.login(user,password); f.prot_p(); f.set_pasv(True)
        banner=f'Verified certificate | {f.sock.version()} / {f.sock.cipher()[0]}\nPROT P (encrypted data channel)\n'
        if action=='List':
            lines=[]; f.retrlines('LIST',lines.append); return banner+('\n'.join(lines) or '(empty directory)')
        if action=='Upload':
            if Path(local).stat().st_size>10*1024*1024: raise ValueError('File exceeds 10 MiB')
            data=Path(local).read_bytes(); reply=f.storbinary('STOR '+remote,io.BytesIO(data))
        elif action=='Download':
            buf=bytearray()
            def receive(chunk):
                buf.extend(chunk)
                if len(buf)>10*1024*1024: raise ValueError('File exceeds 10 MiB')
            reply=f.retrbinary('RETR '+remote,receive); data=bytes(buf); Path(local).write_bytes(data)
        else: raise ValueError('Unknown FTPS operation')
        return f'{banner}{reply}\n{len(data)} bytes | {(time.monotonic()-start)*1000:.1f} ms\nSHA-256: {hashlib.sha256(data).hexdigest()}'


def ssh_command(user,password,command):
    """Run one command over SSH.  The server host key is PINNED, not trusted blindly."""
    import paramiko, mail_ssh_lab
    clean_field(user); clean_field(password); clean_field(command)
    if len(command)>256: raise ValueError('Command exceeds 256 characters')
    host_key=mail_ssh_lab.ensure_host_key()
    client=paramiko.SSHClient()
    client.get_host_keys().add(f'[{config.HOST}]:{config.port("SSH")}',host_key.get_name(),host_key)
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    start=time.monotonic()
    try:
        client.connect(config.HOST,config.port('SSH'),username=user,password=password,
                       look_for_keys=False,allow_agent=False,timeout=8,banner_timeout=8,auth_timeout=8)
        tr=client.get_transport(); cipher=getattr(tr,'remote_cipher','?'); mac=getattr(tr,'remote_mac','?')
        common.log('SSH','TX',command)
        _,out,err=client.exec_command(command,timeout=8)
        text=out.read(65536).decode('utf-8','replace'); status=out.channel.recv_exit_status()
        common.log('SSH','RX',f'exit status {status}')
    finally: client.close()
    fp=':'.join(f'{b:02x}' for b in host_key.get_fingerprint()[:8])
    return (f'Verified SSH host key ({host_key.get_name()}, fingerprint {fp}...) | cipher {cipher} | MAC {mac}\n'
            f'Exit status: {status} | {(time.monotonic()-start)*1000:.0f} ms\n\n{text}')


def imap_operation(action,user,password,number,tls=False):
    """IMAP / IMAPS (read-only).  With tls=True the certificate is verified."""
    import imaplib, secure_lab
    clean_field(user); clean_field(password)
    if tls: m=imaplib.IMAP4_SSL(config.HOST,config.port('IMAPS'),ssl_context=secure_lab.client_context(),timeout=8)
    else:   m=imaplib.IMAP4(config.HOST,config.port('IMAP'),timeout=8)
    try:
        caps=' '.join(m.capabilities)
        m.login(user,password)
        _,info=m.select('INBOX',readonly=True)
        _,found=m.search(None,'ALL'); nums=found[0].decode().split()
        head=f'{"IMAPS (TLS, verified certificate)" if tls else "IMAP (plaintext, lab only)"} | capabilities: {caps}\nINBOX read-only | {len(nums)} messages\n'
        if action=='List': return head+'Message numbers: '+(' '.join(nums) or '(none)')
        n=int(number)
        if n<1: raise ValueError('Message number must be positive')
        status,data=m.fetch(str(n),'(RFC822)')
        if status!='OK' or not data or not isinstance(data[0],tuple): raise ValueError('No such message')
        return head+f'\nMessage {n} ({len(data[0][1])} bytes)\n\n'+data[0][1].decode('utf-8','replace')
    finally:
        try: m.logout()
        except Exception: pass
