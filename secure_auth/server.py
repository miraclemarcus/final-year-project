"""
Localhost HTTP login endpoint.

A separate entry point from main.py (the CLI), but it shares the same auth.db
and the same attempt_login() core. This exposes login over HTTP so an external
process — including the attacker script — can reach it the way any real client
would, with no inside access to the database or to user state.

Run it on its own:  python server.py
It listens on 127.0.0.1:5000 only, so it is never exposed off this machine.
"""

from flask import request, jsonify
from database import app, init_db
from auth_service import attempt_login

# Map each login status to a realistic HTTP code. An external caller only ever
# sees this code plus the JSON body — exactly what a real attacker would get.
STATUS_CODES = {
    "SUCCESS": 200,
    "MFA_REQUIRED": 200,   # Intermediate step: client should resend with a TOTP code
    "RATE_LIMITED": 429,   # Too Many Requests
    "LOCKED": 403,
    "TOTP_LOCKED": 403,
    "INVALID": 401,
    "BAD_PASSWORD": 401,
    "BAD_TOTP": 401,
    "SESSION_EXISTS": 409,  # Conflict: already logged in
}


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    totp_code = data.get("totp_code")  # None if absent

    # request.remote_addr is the real client IP — for a local attacker this is
    # 127.0.0.1. The same value feeds rate limiting and the audit log.
    result = attempt_login(username, password, totp_code=totp_code, ip=request.remote_addr)

    http_code = STATUS_CODES.get(result["status"], 400)
    return jsonify(result), http_code


if __name__ == "__main__":
    init_db()  # Shares auth.db with the CLI; creates tables if missing
    # host="127.0.0.1" keeps the server bound to this machine only
    app.run(host="127.0.0.1", port=5000)