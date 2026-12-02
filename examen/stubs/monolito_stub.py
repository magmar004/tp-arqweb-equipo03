import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("STUB_PORT", "8081"))
MODE = os.environ.get("STUB_MODE", "backend")  # "monolito" o "backend"


class StubHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "monolito":
            self._send_json(200, {"status": "ok", "service": "bookstack-monolito-stub", "path": self.path})
            return

        self._send_json(
            200,
            {
                "status": "ok",
                "path": self.path,
                "client_id": self.headers.get("X-Auth-Client-Id", ""),
                "jti": self.headers.get("X-Auth-Jti", ""),
            },
        )

    def do_POST(self):
        if MODE == "monolito":
            self._send_json(200, {"status": "ok", "service": "bookstack-monolito-stub"})
            return
        self._send_json(
            202,
            {
                "job_id": "job-stub-001",
                "status": "queued",
                "client_id": self.headers.get("X-Auth-Client-Id", ""),
            },
        )

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), StubHandler).serve_forever()