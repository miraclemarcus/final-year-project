import pyotp
import qrcode
import config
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

    while True:
        username = input("Enter username: ")

        user_exists = db.session.execute(db.select(User).where(User.username == username)).scalar()
        if not user_exists:
            break

        print(f"User {username} already exists!")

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

    hashed_pw = hash_password(passw)
    enable_totp = input("Enable TOTP? (y/n): ")
    if enable_totp == "y":
        totp_secret = generate_totp_secret()
        encrypted_secret = cipher.encrypt(totp_secret.encode())
        mfa_enabled=True

        totp = pyotp.TOTP(totp_secret)
        uri = totp.provisioning_uri(name=username, issuer_name="Secure Auth FYP")

        qr = qrcode.QRCode()
        qr.add_data(uri)
        qr.make(fit=True)
        print("QR Codes are only valid for 5 minutes.")
        qr.print_ascii(invert=True)
    else:
        encrypted_secret = None
        mfa_enabled=False

    new_user = User(
        username=username,
        password=hashed_pw,
        totp_secret=encrypted_secret,
        mfa_enabled=mfa_enabled
    )


    db.session.add(new_user)
    db.session.commit()
    print(f"User {username} created.")

def authenticate_user(ip=None):

    if ip is None:
        ip = request.remote_addr

    record_request(ip)
    if is_rate_limited(ip):
        log_event("RATE_LIMITED", "UNKNOWN", ip)
        return

    username = input("Enter username: ")
    user = db.session.execute(db.select(User).where(User.username == username)).scalar()

    # Check if user exists or locked out
    if not user or is_locked_out(user):
        print("Invalid credentials or account locked")
        return

    while True:
        # Check if user still locked out
        if is_locked_out(user):
            print("Invalid credentials or account locked")
            return

        password = input("Enter password: ")

        if user and verify_password(user.password, password):
            user.failed_attempts = 0
            db.session.commit()
            if user.mfa_enabled:
                while True:
                    totp = input("Enter TOTP: ")
                    if verify_totp(user.totp_secret, totp):

                        if has_active_session(user):
                            print("Active session already exists. Please logout first.")
                            return

                        # TOTP valid
                        token = create_session(user)
                        log_event("LOGIN_SUCCESS", user.username, ip)
                        print(f"Session token: {token}")
                        return
                    else:
                        # TOTP invalid
                        print("Invalid TOTP token")
                        # TOTP lockout
                        record_failed_attempts(user)
                        log_event("WRONG_TOTP", user.username, ip)
                        lockout_duration = get_lockout_duration(user, is_totp=True)
                        if lockout_duration is not None:
                            lock_user(user, lockout_duration)
                            log_event("TOTP_LOCKED", user.username, ip)
                            return
            else:
                if has_active_session(user):
                    print("Active session already exists. Please logout first.")
                    return

                token = create_session(user)
                log_event("LOGIN_SUCCESS", user.username, ip)
                print(token)
                return
        else:
            record_failed_attempts(user)
            log_event("LOGIN_FAILED", user.username, ip)

            if user.failed_attempts < config.MAX_FAILED_ATTEMPTS:
                print('Credentials incorrect, try again')
            else:
                # Password lockout
                print("Invalid credentials. Account locked")
                lockout_duration = get_lockout_duration(user)
                if lockout_duration is not None:
                    lock_user(user, lockout_duration)
                    log_event("USER_LOCKED", user.username, ip)
                    print(f"Try again in {lockout_duration // 60} minutes")
                    return

def access_protected_route():
    user_token = input("Enter your token: ")
    user_id = validate_session(user_token)
    if not user_id:
        log_event("ACCESS_DENIED", "UNKNOWN", "N/A")
        print("Invalid session!")
    else:
        user = db.session.execute(db.select(User).where(User.id == user_id)).scalar()
        log_event("ACCESS_GRANTED", user.username, "N/A")
        print(f"Welcome, {user.username}!")

def logout():
    user_token = input("Enter your token: ")
    user_id = validate_session(user_token)
    if user_id and terminate_session(user_token):
        user = db.session.execute(db.select(User).where(User.id == user_id)).scalar()
        log_event("LOGOUT", user.username, "N/A")
        print("User session has been deleted!")
    else:
        print("Session could not be deleted!")

def query_logs():
    logs = db.session.query(Auditlog).all()
    for log in logs:
        date_time = datetime.fromtimestamp(log.timestamp)
        print(f"[{date_time}] {log.event_type} - {log.username} - {log.ip_address}")
