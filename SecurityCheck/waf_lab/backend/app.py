"""
OmniCheck Multi-WAF Lab - Lightweight Echo Backend Application.
Pure Python stdlib (http.server) with zero external dependencies.
Returns 200 OK JSON request metadata so OmniCheck can unambiguously verify
whether a WAF passed or blocked a test request.
"""

import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


HOST = os.environ.get("BACKEND_HOST", "0.0.0.0")
PORT = int(os.environ.get("BACKEND_PORT", "5000"))

ALLOWED_PATHS = {"/", "/search", "/login", "/api/comment", "/health"}


class LabBackendHandler(BaseHTTPRequestHandler):
    server_version = "OmniCheckLabBackend/1.0"

    def _send_json(self, status_code: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-OmniCheck-Backend", "reached")
        self.end_headers()
        self.wfile.write(raw)

    def _handle_request(self, method: str) -> None:
        parsed = urlparse(self.path)
        route = parsed.path or "/"
        query_params = parse_qs(parsed.query, keep_blank_values=True)

        body_text = ""
        content_length = int(self.headers.get("Content-Length", "0") or "0")
        if content_length > 0:
            raw_body = self.rfile.read(min(content_length, 65536))
            body_text = raw_body.decode("utf-8", errors="replace")

        if route == "/health":
            self._send_json(
                200,
                {
                    "status": "healthy",
                    "service": "omnicheck-waf-lab-backend",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                },
            )
            return

        payload = {
            "status": "ok",
            "service": "omnicheck-waf-lab-backend",
            "backend_reached": True,
            "method": method,
            "path": route,
            "known_endpoint": route in ALLOWED_PATHS,
            "query": query_params,
            "body_preview": body_text[:500],
            "headers": {
                "host": self.headers.get("Host", ""),
                "user_agent": self.headers.get("User-Agent", ""),
                "content_type": self.headers.get("Content-Type", ""),
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self._send_json(200, payload)

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("X-OmniCheck-Backend", "reached")
        self.end_headers()

    def log_message(self, format: str, *args) -> None:
        print(f"[Backend] {self.address_string()} - {format % args}", flush=True)


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), LabBackendHandler)
    print(f"[OmniCheck WAF Lab] Backend listening on http://{HOST}:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
