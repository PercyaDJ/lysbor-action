"""Local stand-in for the Lysbor API: the self-test never contacts lysbor.com and needs no key."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

REPLY = {
    "sbom": {"component_count": 1, "findings_summary": {"critical": 1, "high": 0, "medium": 0, "low": 0}},
    "new_findings": 1,
}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ok = b"CycloneDX" in body and self.headers.get("Authorization") == "Bearer lys_test"
        self.send_response(201 if ok else 400)
        self.end_headers()
        self.wfile.write(json.dumps(REPLY).encode())

    def do_GET(self):
        self.send_response(200)
        self.end_headers()


HTTPServer(("127.0.0.1", 8099), Handler).serve_forever()
