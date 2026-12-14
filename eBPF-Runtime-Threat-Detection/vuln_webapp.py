from http.server import BaseHTTPRequestHandler, HTTPServer
import urllib.parse
import subprocess
import os


class VulnerableHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/ping":
            host = params.get("host", ["127.0.0.1"])[0]
            self.send_response(200)
            self.send_header("Content-type", "text/plain")
            self.end_headers()

            try:
                # INTENTIONALLY VULNERABLE: shell=True permits command injection.
                output = subprocess.check_output(
                    f"ping -c 1 {host}",
                    shell=True,
                    stderr=subprocess.STDOUT,
                    timeout=3,
                )
                self.wfile.write(output)
            except subprocess.CalledProcessError as exc:
                message = (
                    f"Command failed (Exit {exc.returncode}): "
                    f"{exc.output.decode(errors='replace')}"
                )
                self.wfile.write(message.encode())
            except Exception as exc:
                self.wfile.write(f"Blocked or Error: {exc}".encode())
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Web App Running. Use /ping?host=127.0.0.1")

    def log_message(self, format, *args):
        # Keep terminal output clean.
        return


if __name__ == "__main__":
    print(
        f"[*] Starting Vulnerable Web Server on port 8080 "
        f"(PID: {os.getpid()})..."
    )
    server = HTTPServer(("127.0.0.1", 8080), VulnerableHandler)
    server.serve_forever()
