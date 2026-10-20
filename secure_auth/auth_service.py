# Core authentication service: registration, login, protected route access,
# logout and audit log viewing.


import pyotp
import qrcode
from database import db
from password_utils import hash_password, verify_password, validate_password
from totp_utils import generate_totp_secret, verify_totp
from models import User, Auditlog
from encryption import cipher
from lockout_manager import is_locked_out, record_failed_attempts, lock_user, get_lockout_duration
from session_manager import has_active_session, create_session, validate_session, terminate_session
from flask import request
from rate_limiter import record_request, is_rate_limited
from audit_logger import log_event
from datetime import datetime


def create_user():
    """Register a new user with a strong password and optional TOTP MFA."""

    # Keep prompting until the username is free
    while True:
        username = input("Enter username: ")

        user_exists = db.session.execute(db.select(User).where(User.username == username)).scalar()
        if not user_exists:
            break

        print(f"User {username} already exists!")

    # Keep prompting until the password passes every strength check
    while True:
        print("Password requirements:")
        print("- At least 10 characters long")
        print("- At least one uppercase letter")
        print("- At least one number")
        print("- At least one special character (!@#$%^&*)")
        passw = input("Enter password: ")

        if not validate_password(passw):
            print(f"Password does not meet requirements!")
            continue
        break

    hashed_pw = hash_password(passw)  # Plaintext password is never stored
    enable_totp = input("Enable TOTP? (y/n): ")
    if enable_totp == "y":
        totp_secret = generate_totp_secret()
        # Encrypt before storage so a database leak doesn't expose raw secrets.
        encrypted_secret = cipher.encrypt(totp_secret.encode())
        mfa_enabled = True

        # The plaintext secret is used once here to build the provisioning URI
        # that authenticator apps read from the QR code
        totp = pyotp.TOTP(totp_secret)
        uri = totp.provisioning_uri(name=username, issuer_name="Secure Auth FYP")

        # Render the QR code as text so it works in a terminal
        qr = qrcode.QRCode()
        qr.add_data(uri)
        qr.make(fit=True)
        print("QR Codes are only valid for 5 minutes.")
        qr.print_ascii(invert=True)
    else:
        encrypted_secret = None
        mfa_enabled = False

    new_user = User(
        username=username,
        password=hashed_pw,
        totp_secret=encrypted_secret,
        mfa_enabled=mfa_enabled
    )

    db.session.add(new_user)
    db.session.commit()
    log_event("USER_CREATED", username, "N/A")
    print(f"User {username} created.")


def attempt_login(username, password, totp_code=None, ip="N/A"):

    record_request(ip)
    if is_rate_limited(ip):
        log_event("RATE_LIMITED", "UNKNOWN", ip)
        return {"status": "RATE_LIMITED"}

    user = db.session.execute(db.select(User).where(User.username == username)).scalar()

    # Same result for "no such user" and "locked" so the response can't be
    # used to discover which usernames exist
    if not user or is_locked_out(user):
        return {"status": "INVALID"}

    if not verify_password(user.password, password):
        # Wrong password: count it, and lock once the threshold is reached
        record_failed_attempts(user)
        log_event("LOGIN_FAILED", user.username, ip)
        lockout_duration = get_lockout_duration(user)
        if lockout_duration is not None:
            lock_user(user, lockout_duration)
            log_event("USER_LOCKED", user.username, ip)
            return {"status": "LOCKED"}
        return {"status": "BAD_PASSWORD"}


    if user.mfa_enabled:
        # No code supplied yet: tell the caller a second factor is needed
        if totp_code is None:
            return {"status": "MFA_REQUIRED"}

        if not verify_totp(user.totp_secret, totp_code):
            # Wrong TOTP: uses the stricter TOTP threshold and duration
            record_failed_attempts(user)
            log_event("WRONG_TOTP", user.username, ip)
            lockout_duration = get_lockout_duration(user, is_totp=True)
            if lockout_duration is not None:
                lock_user(user, lockout_duration)
                log_event("TOTP_LOCKED", user.username, ip)
                return {"status": "TOTP_LOCKED"}
            return {"status": "BAD_TOTP"}

    # Fully authenticated — enforce one active session per user
    if has_active_session(user):
        return {"status": "SESSION_EXISTS"}

    # Password correct: clear leftover failures so old mistakes don't count
    # towards a future lockout
    user.failed_attempts = 0
    db.session.commit()

    token = create_session(user)
    log_event("LOGIN_SUCCESS", user.username, ip)
    return {"status": "SUCCESS", "token": token}


def authenticate_user(ip=None):

    if ip is None:
        ip = request.remote_addr

    username = input("Enter username: ")

    while True:
        password = input("Enter password: ")
        result = attempt_login(username, password, ip=ip)
        status = result["status"]

        if status == "RATE_LIMITED":
            print("Too many attempts. Try again later.")
            return
        if status == "INVALID":
            print("Invalid credentials or account locked")
            return
        if status == "LOCKED":
            print("Invalid credentials. Account locked")
            return
        if status == "BAD_PASSWORD":
            print("Credentials incorrect, try again")
            continue
        break

    if status == "SESSION_EXISTS":
        print("Active session already exists. Please logout first.")
        return
    if status == "SUCCESS":
        print(result["token"])
        return

    while True:
        totp = input("Enter TOTP: ")
        result = attempt_login(username, password, totp_code=totp, ip=ip)
        status = result["status"]

        if status == "TOTP_LOCKED":
            print("Invalid TOTP token")
            return
        if status == "BAD_TOTP":
            print("Invalid TOTP token")
            continue
        if status == "SESSION_EXISTS":
            print("Active session already exists. Please logout first.")
            return
        if status == "SUCCESS":
            print(f"Session token: {result['token']}")
            return
        print("Invalid credentials or account locked")
        return


def access_protected_route():
    #Simulate a protected resource that requires a valid session token.
    user_token = input("Enter your token: ")
    user_id = validate_session(user_token)
    if not user_id:
        # Token is unknown, expired or logged out
        log_event("ACCESS_DENIED", "UNKNOWN", "N/A")
        print("Invalid session!")
    else:
        user = db.session.execute(db.select(User).where(User.id == user_id)).scalar()
        log_event("ACCESS_GRANTED", user.username, "N/A")
        print(f"Welcome, {user.username}!")


def logout():
    # End a session so its token can no longer be used.
    user_token = input("Enter your token: ")
    user_id = validate_session(user_token)
    if user_id and terminate_session(user_token):
        user = db.session.execute(db.select(User).where(User.id == user_id)).scalar()
        log_event("LOGOUT", user.username, "N/A")
        print("User session has been deleted!")
    else:
        print("Session could not be deleted!")


def query_logs():
    # Print every audit log entry with a human-readable timestamp.
    logs = db.session.query(Auditlog).all()
    for log in logs:
        date_time = datetime.fromtimestamp(log.timestamp)
        print(f"[{date_time}] {log.event_type} - {log.username} - {log.ip_address}")