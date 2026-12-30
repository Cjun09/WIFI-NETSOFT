import ipaddress
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit


def portal_ip():
    value = os.environ.get("PISOWIFI_LAN_IP", "10.0.0.1")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("PISOWIFI_LAN_IP must be an IP address") from exc


class PortalRedirectHandler(BaseHTTPRequestHandler):
    def _redirect(self):
        path = urlsplit(self.path).path
        if not path.startswith("/") or path.startswith("//"):
            path = "/"
        location = "http://{}:2080".format(portal_ip()) + quote(
            path, safe="/%:@!$&'()*+,;=-._~"
        )
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._redirect()

    def do_HEAD(self):
        self._redirect()


def main():
    server = ThreadingHTTPServer((portal_ip(), 80), PortalRedirectHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
