"""Serve just the lab proxy's identity without mounting the host Docker socket."""
import http.server
import json
import socketserver
import sys

identity = {"Id": sys.argv[1], "Name": sys.argv[2]}


class Inspect(http.server.BaseHTTPRequestHandler):
    def address_string(self):
        return "lab"

    def do_GET(self):
        if self.path.endswith("/containers/" + identity["Id"] + "/json"):
            body = json.dumps(identity).encode()
        elif self.path.split("?")[0].endswith("/networks"):
            body = b"[]"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with socketserver.UnixStreamServer("/var/run/docker.sock", Inspect) as server:
    server.serve_forever()
