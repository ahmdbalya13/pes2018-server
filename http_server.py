#!/usr/bin/env python3
"""Server HTTP tiruan untuk PES 2018 PS3 (pengganti ntl.service dan info.service Konami).

Menjawab:
  POST /ntl/api/GateInfo.php         -> format jawaban asli Konami (SERVER_TIME dinamis)
  GET  /<kode>/info/info_us.txt      -> teks pendek (atau isi responses/info_us.txt bila ada)
  lainnya                            -> dicatat penuh, dijawab 404

Semua request dicatat ke logs/http.jsonl (header, body, dan hasil decode req=<hex>).

Pemakaian (port 80 butuh sudo dan harus bebas dari httpd):
    sudo python3 http_server.py
Untuk uji di port lain:
    python3 http_server.py 8080
"""
import datetime
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
LOGDIR = os.path.join(BASE, "logs")
os.makedirs(LOGDIR, exist_ok=True)
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 80

DEFAULT_INFO = "G442 Playstation - server uji coba.\n"
PUT_LOG_URL = "http://ntljp21.service.konami.net/ntl/api/general/ReportLog.php"

lock = threading.Lock()


def log(**kw):
    kw = {"t": datetime.datetime.now().isoformat(timespec="milliseconds"), **kw}
    line = json.dumps(kw, ensure_ascii=False)
    with lock:
        print(line, flush=True)
        with open(os.path.join(LOGDIR, "http.jsonl"), "a", encoding="utf-8") as f:
            f.write(line + "\n")


def decode_req(body):
    """Body asli berbentuk req=<hex>; kembalikan teks hasil decode atau None."""
    try:
        q = parse_qs(body.decode("ascii"))
        return bytes.fromhex(q["req"][0]).decode("utf-8", "replace")
    except Exception:
        return None


def gate_info_body():
    # Meniru jawaban asli: baris "KUNCI: nilai" dengan \n, diakhiri \n.
    return (
        "STATUS: 200\n"
        "API_STATUS: 1\n"
        "LOG_ACTIVE: 1\n"
        "SERVER_TIME: %d\n"
        "PUT_LOG_URL: %s\n" % (int(time.time()), PUT_LOG_URL)
    ).encode()


def info_text():
    path = os.path.join(BASE, "responses", "info_us.txt")
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    return DEFAULT_INFO.encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return "nginx"

    def log_message(self, *args):
        pass  # pencatatan kita sendiri

    def _send(self, code, body, ctype="text/html; charset=UTF-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        path = self.path.split("?")[0]
        event = {
            "kind": "http",
            "peer": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "headers": dict(self.headers.items()),
            "body": body.decode("latin-1"),
        }
        decoded = decode_req(body)
        if decoded is not None:
            event["req_decoded"] = decoded

        if self.command == "POST" and path == "/ntl/api/GateInfo.php":
            event["reply"] = "GateInfo"
            log(**event)
            self._send(200, gate_info_body())
        elif self.command == "GET" and path.endswith("/info/info_us.txt"):
            event["reply"] = "info_us.txt"
            log(**event)
            self._send(200, info_text(), "text/plain; charset=UTF-8")
        else:
            event["reply"] = "404"
            log(**event)
            self._send(404, b"Not Found")

    do_GET = handle_any
    do_POST = handle_any
    do_PUT = handle_any


def main():
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    except OSError as e:
        sys.exit("Gagal membuka port %d: %s\n(Kalau port 80: hentikan httpd dulu.)" % (PORT, e))
    log(kind="listening", proto="http", port=PORT)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("Berhenti.")


if __name__ == "__main__":
    main()
