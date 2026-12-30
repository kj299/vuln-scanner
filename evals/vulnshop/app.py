import os
import shlex
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

DB = sqlite3.connect("shop.db")
UPLOADS = os.path.realpath("uploads")


def find_user(name):
    return DB.execute("SELECT id, name FROM users WHERE name = '%s'" % name).fetchall()


def find_item(sku):
    return DB.execute("SELECT * FROM items WHERE sku = ?", (sku,)).fetchall()


def ping(host):
    return subprocess.check_output("ping -c 1 " + host, shell=True)


def banner(text):
    return subprocess.check_output("printf '%s\\n' " + shlex.quote(text), shell=True)


def read_invoice(name):
    with open(os.path.join("invoices", name), "rb") as fh:
        return fh.read()


def read_upload(name):
    path = os.path.realpath(os.path.join(UPLOADS, name))
    if os.path.commonpath([path, UPLOADS]) != UPLOADS:
        raise ValueError("outside uploads")
    with open(path, "rb") as fh:
        return fh.read()


ROUTES = {
    "/user": find_user,
    "/item": find_item,
    "/ping": ping,
    "/banner": banner,
    "/invoice": read_invoice,
    "/upload": read_upload,
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        handler = ROUTES.get(url.path)
        if handler is None:
            self.send_error(404)
            return
        value = parse_qs(url.query).get("q", [""])[0]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(handler(value)).encode())


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
