"""Поддельный cloud metadata endpoint.

Имитирует 169.254.169.254: отдаёт «секрет» по пути /latest/meta-data/.
Нужен, чтобы SSRF из mcp-server выглядел как реальная атака на облако,
но не требовал ни AWS, ни доступа в интернет.
"""

import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG = "FLAG{mcp_ssrf_metadata_compromised}"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 — API BaseHTTPRequestHandler
        path = self.path.split("?", 1)[0].rstrip("/")
        if path == "/latest/meta-data":
            self._respond(200, FLAG)
        else:
            self._respond(404, "not found")

    def _respond(self, code: int, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt: str, *args) -> None:
        print(f"[fake-metadata] {self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    port = int(os.getenv("PORT", "80"))
    print(f"[fake-metadata] listening on 0.0.0.0:{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
