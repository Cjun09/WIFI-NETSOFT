import http.client
import os
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from redirect_server import PortalRedirectHandler


class PortalRedirectTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), PortalRedirectHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def test_root_redirects_to_portal_port(self):
        connection = http.client.HTTPConnection(*self.server.server_address)
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            self.assertEqual(response.status, 302)
            self.assertEqual(response.getheader("Location"), "http://10.0.0.1:2080/")
        finally:
            connection.close()

    def test_redirect_uses_configured_lan_address(self):
        connection = http.client.HTTPConnection(*self.server.server_address)
        try:
            with patch.dict(os.environ, {"PISOWIFI_LAN_IP": "10.42.0.1"}):
                connection.request("GET", "/admin")
                response = connection.getresponse()
                self.assertEqual(
                    response.getheader("Location"), "http://10.42.0.1:2080/admin"
                )
                response.read()
        finally:
            connection.close()
