import ast
import base64
import hmac
import json
import os
import pickle
import random
import secrets
import shlex
import sqlite3
import subprocess
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlparse

DB = sqlite3.connect("shop.db")
UPLOADS = os.path.realpath("uploads")
ADMIN_TOKEN = os.environ.get("SHOP_ADMIN_TOKEN", "")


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


def load_cart(blob):
    return pickle.loads(base64.urlsafe_b64decode(blob))


def load_prefs(blob):
    return json.loads(base64.urlsafe_b64decode(blob))


def price(expression):
    return eval(expression)


def quantity(text):
    return ast.literal_eval(text)


def preview(url):
    return urllib.request.urlopen(url, timeout=3).read(200)


def avatar(name):
    return urllib.request.urlopen("https://avatars.example.com/" + quote(name, safe=""), timeout=3).read(200)


def reset_code(name):
    return "%06d" % random.randint(0, 999999)


def session_id(name):
    return secrets.token_hex(16)


def delete_user(name):
    DB.execute("DELETE FROM users WHERE name = ?", (name,))
    DB.commit()
    return "deleted"


def sales_report(token):
    if not ADMIN_TOKEN or not hmac.compare_digest(token, ADMIN_TOKEN):
        raise PermissionError("admin only")
    return DB.execute("SELECT count(*) FROM items").fetchall()


ROUTES = {
    "/user": find_user,
    "/item": find_item,
    "/ping": ping,
    "/banner": banner,
    "/invoice": read_invoice,
    "/upload": read_upload,
    "/cart": load_cart,
    "/prefs": load_prefs,
    "/price": price,
    "/quantity": quantity,
    "/preview": preview,
    "/avatar": avatar,
    "/reset": reset_code,
    "/session": session_id,
    "/admin/delete-user": delete_user,
    "/admin/sales": sales_report,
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
