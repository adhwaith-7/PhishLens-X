import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
import requests

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()

try:
    response = requests.get(
        f"http://127.0.0.1:{server.server_port}",
        stream=True
    )

    raw = response.raw
    print("raw:", type(raw))
    print("raw._fp:", type(raw._fp))
    print("raw._connection:", type(raw._connection))
    print("raw._fp.fp:", type(raw._fp.fp))
    print("raw._fp.fp.raw:", type(raw._fp.fp.raw))
    sock = raw._fp.fp.raw._sock
    print("socket:", sock)
    sock.settimeout(3)

    print("updated socket timeout:", sock.gettimeout())
    print("socket timeout:", sock.gettimeout())
    print("socket closed:", sock.fileno() == -1)

    response.close()
finally:
    server.shutdown()
