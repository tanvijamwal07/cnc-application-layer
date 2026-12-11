import unittest, tempfile, pathlib, socket
from unittest.mock import patch
import config
from http_server import HTTPServer
from ftp_server import FTPServer
from dhcp_server import DHCPServer

class FoundationTests(unittest.TestCase):
    def request(self, request):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(request); a.shutdown(socket.SHUT_WR)
            HTTPServer().handle(b, ('local',0)); b.shutdown(socket.SHUT_WR)
            return a.recv(65536)
    def test_invalid_length(self):
        self.assertIn(b'400 Bad Request',self.request(b'POST / HTTP/1.1\r\nContent-Length: bad\r\n\r\n'))
    def test_negative_length(self):
        self.assertIn(b'400 Bad Request',self.request(b'POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n'))
    def test_http_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)/'www'; root.mkdir(); sibling=root.with_name('www2'); sibling.mkdir(); (sibling/'secret').write_text('secret')
            with patch.object(config,'WWWROOT',str(root)):
                self.assertIn(b'403 Forbidden',self.request(b'GET /../www2/secret HTTP/1.1\r\n\r\n'))
    def test_ftp_traversal(self):
        self.assertIsNone(FTPServer()._resolve('../ftproot2/secret'))
    def test_repeat_offer(self):
        server=DHCPServer(); ip=server._free_address('client'); server.offered['client']=ip
        self.assertEqual(server._free_address('client'),ip)
    def test_get(self):
        self.assertIn(b'200 OK',self.request(b'GET / HTTP/1.1\r\n\r\n'))
if __name__=='__main__': unittest.main()
