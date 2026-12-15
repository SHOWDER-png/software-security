"""Week 6 Authentication & Access Control — FIXED version. Sandbox only; for authorized lab use."""
import hmac
import os
import secrets
import time

import jwt  # pip install pyjwt
from flask import Flask, request, jsonify

app = Flask(__name__)

# CWE-321/798 fix: no hard-coded key. Use JWT_SECRET if provided, else a fresh random key per start.
SECRET = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(32)
AUDIENCE = "week06-lab"
TOKEN_TTL = 900  # seconds

FLAG_IDOR = os.environ.get("FLAG_IDOR", "FLAG{idor_demo}")
FLAG_JWT = os.environ.get("FLAG_JWT", "FLAG{jwt_demo}")

USERS = {"alice": "alicepw", "bob": "bobpw"}
# Orders keyed by id; each belongs to an owner.
ORDERS = {
    1: {"owner": "alice", "item": "Laptop", "total": 1200},
    2: {"owner": "bob", "item": "Phone", "total": 800, "note": FLAG_IDOR},
}


def decode_identity(token: str, secret: str, audience: str) -> str:
    """Authentication: verify the JWT and return its subject, or raise jwt.InvalidTokenError."""
    payload = jwt.decode(
        token,
        secret,
        algorithms=["HS256"],  # only HS256: rejects alg:none
        audience=audience,
        options={"require": ["sub", "exp", "aud"]},
    )
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise jwt.InvalidTokenError("missing sub")
    return sub


def owns_order(user: str, order: dict) -> bool:
    """Authorization: deny by default; only the owner may read the order."""
    return order.get("owner") == user


def current_user():
    """Return the authenticated user name, or None when the request has no valid token."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth.split(" ", 1)[1].strip()
    if not token:
        return None
    try:
        return decode_identity(token, SECRET, AUDIENCE)
    except jwt.InvalidTokenError:
        return None


@app.route("/")
def index():
    return jsonify(
        lab="Week 6 — Auth & Access Control (FIXED)",
        endpoints={
            "POST /login": "JSON {user, pw} -> JWT",
            "GET /api/orders/<id>": "owner only",
            "GET /api/admin": "admin only",
        },
    )


@app.route("/login", methods=["POST"])
def login():
    body = request.get_json(silent=True) or {}
    user = body.get("user")
    pw = body.get("pw")
    ok = (
        isinstance(user, str)
        and isinstance(pw, str)
        and user in USERS
        and hmac.compare_digest(USERS[user].encode(), pw.encode())
    )
    if not ok:
        return jsonify(error="bad credentials"), 401
    now = int(time.time())
    token = jwt.encode(
        {"sub": user, "aud": AUDIENCE, "iat": now, "exp": now + TOKEN_TTL},
        SECRET,
        algorithm="HS256",
    )
    return jsonify(token=token)


@app.route("/api/orders/<int:oid>")
def get_order(oid):
    user = current_user()
    if user is None:
        return jsonify(error="invalid token"), 401
    order = ORDERS.get(oid)
    if not order:
        return jsonify(error="not found"), 404
    # CWE-639 fix: ownership check on every object (deny by default).
    if not owns_order(user, order):
        return jsonify(error="forbidden"), 403
    return jsonify(order)


@app.route("/api/admin")
def admin():
    user = current_user()
    if user is None:
        return jsonify(error="invalid token"), 401
    if user != "admin":
        return jsonify(error="forbidden"), 403
    return jsonify(flag=FLAG_JWT)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
