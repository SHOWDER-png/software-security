"""Week 4 Injection & Input Handling — FIXED version. Sandbox only; for authorized lab use."""
import ipaddress
import os
import sqlite3
import subprocess
import uuid
from flask import Flask, request, g, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # 1 MB upload cap
DB = "/tmp/week04.db"
UPLOAD_DIR = "/tmp/uploads"
ALLOWED_EXT = {".txt", ".png", ".jpg", ".jpeg", ".pdf"}  # allow-list of safe types
FLAG_SQLI = os.environ.get("FLAG_SQLI", "FLAG{sqli_demo}")
FLAG_CMDI = os.environ.get("FLAG_CMDI", "FLAG{cmdi_demo}")
os.makedirs(UPLOAD_DIR, exist_ok=True)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
    return g.db


@app.teardown_appcontext
def close_db(exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()


def seed():
    con = sqlite3.connect(DB)
    con.execute("DROP TABLE IF EXISTS users")
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    con.executemany("INSERT INTO users (username, password) VALUES (?, ?)",
                    [("alice", "alicepw"), ("bob", "bobpw"), ("admin", FLAG_SQLI)])
    con.commit()
    con.close()
    try:
        open("/flag.txt", "w").write(FLAG_CMDI + "\n")
    except Exception:
        pass


@app.route("/")
def index():
    return (
        "Week 4 — Injection lab (FIXED)\n"
        "Endpoints:\n"
        "  /login?user=&pw=\n"
        "  /search?q=\n"
        "  /ping?host=   (single IPv4 only)\n"
        "  /upload       (allow-listed types only)\n",
        200,
        {"Content-Type": "text/plain; charset=utf-8"},
    )


@app.route("/login")
def login():
    user = request.args.get("user", "")
    pw = request.args.get("pw", "")
    # CWE-89 fix: parameterized query — input is bound as data, never parsed as SQL.
    row = db().execute(
        "SELECT id, username FROM users WHERE username = ? AND password = ?", (user, pw)
    ).fetchone()
    return ("Welcome %s\n" % row[1]) if row else "Login failed\n"


@app.route("/search")
def search():
    term = request.args.get("q", "")
    # CWE-89 fix: the wildcard % is added in Python and the whole pattern is bound as a parameter.
    rows = db().execute(
        "SELECT id, username FROM users WHERE username LIKE ?", ("%" + term + "%",)
    ).fetchall()
    return "\n".join("%s:%s" % r for r in rows) + "\n"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # CWE-78 fix: allow-list one IPv4 address, then run without a shell (argv list).
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return jsonify(error="invalid IPv4 address"), 400
    try:
        out = subprocess.run(["ping", "-c", "1", host], shell=False,
                             capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        return jsonify(error="ping timed out"), 504
    return "<pre>%s</pre>" % (out.stdout + out.stderr)


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "GET":
        return '<form method=post enctype=multipart/form-data><input type=file name=f><input type=submit></form>'
    f = request.files.get("f")
    if f is None or not f.filename:
        return jsonify(error="no file"), 400
    # CWE-434 fix: extension allow-list + server-chosen random filename (client name never used as a path).
    ext = os.path.splitext(secure_filename(f.filename))[1].lower()
    if ext not in ALLOWED_EXT:
        return jsonify(error="file type not allowed"), 400
    dest = os.path.join(UPLOAD_DIR, uuid.uuid4().hex + ext)
    f.save(dest)
    return "saved to %s\n" % dest


if __name__ == "__main__":
    seed()
    # debug=True exposes the Werkzeug debugger (remote code execution) — keep it off.
    app.run(host="0.0.0.0", port=5000, debug=False)