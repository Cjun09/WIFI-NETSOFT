from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit


PORTAL_URL = "http://10.0.0.1:2080"


class PortalRedirectHandler(BaseHTTPRequestHandler):
    def _redirect(self):
        path = urlsplit(self.path).path
        if not path.startswith("/") or path.startswith("//"):
            path = "/"
        location = PORTAL_URL + quote(path, safe="/%:@!$&'()*+,;=-._~")
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._redirect()

    def do_HEAD(self):
        self._redirect()


def main():
    server = ThreadingHTTPServer(("10.0.0.1", 80), PortalRedirectHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
