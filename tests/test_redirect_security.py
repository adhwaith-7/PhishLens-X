
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from backend.analyzers.redirect_analyzer import analyze_redirects


class RedirectTestHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path == "/to-localhost":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/")
            self.end_headers()

        elif self.path == "/to-metadata":
            self.send_response(302)
            self.send_header(
                "Location",
                "http://169.254.169.254/latest/meta-data/"
            )
            self.end_headers()

        elif self.path == "/to-private":
            self.send_response(302)
            self.send_header(
                "Location",
                "http://192.168.1.1/"
            )
            self.end_headers()

        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()

        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Test server running")

    def log_message(self, format, *args):
        pass


def run_test(name, condition):
    result = "PASS" if condition else "FAIL"
    print(f"[{result}] {name}")
    return condition


def main():

    server = HTTPServer(
        ("127.0.0.1", 0),
        RedirectTestHandler
    )

    port = server.server_address[1]

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True
    )

    thread.start()

    base_url = f"http://127.0.0.1:{port}"

    try:

        print("\nPHISHLENS X REDIRECT SECURITY TESTS")
        print("=" * 50)

        # The local server itself must not be reachable by the analyzer.
        result = analyze_redirects(base_url)

        test1 = run_test(
            "Direct localhost destination rejected",
            result.get("status") == "request_error"
        )

        # The server is only used to construct redirect responses.
        # We need to reach it locally for these integration tests.
        # The production validator intentionally blocks localhost.
        #
        # Therefore, this test suite requires a test-only way to
        # exercise redirect handling without weakening production
        # destination validation.

        print("\nNOTE: Redirect integration tests require an isolated")
        print("test transport or injectable resolver/connection.")
        print("Production validation must remain enabled.")

        return test1

    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    success = main()

    if not success:
        raise SystemExit(1)
