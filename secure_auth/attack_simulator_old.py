from database import db, app
from models import User
from password_utils import verify_password
from lockout_manager import record_failed_attempts, is_locked_out, get_lockout_duration, lock_user
from rate_limiter import record_request, is_rate_limited
from audit_logger import log_event
import config
import socket


hostname = socket.gethostname()
ip = socket.gethostbyname(hostname)

def simulate_bruteforce_func():
    username = input("Enter username: ")
    user = db.session.execute(db.select(User).where(User.username == username)).scalar()
    for i in range(config.MAX_FAILED_ATTEMPTS):
        record_failed_attempts(user)
        log_event("LOGIN_FAILED", username, ip)
        lockout_duration = get_lockout_duration(user, False)
        if lockout_duration is not None:
            lock_user(user, lockout_duration)
            log_event("USER_LOCKED", username, ip)
            print(f"Account locked for {lockout_duration} seconds after {i+1} attempts")
            break


def simulate_totp_exhaustion():
    username = input("Enter username: ")
    user = db.session.execute(db.select(User).where(User.username == username)).scalar()
    if not user:
        print("Invalid credentials or account locked")
        return
    password = input("Enter password: ")
    if user and verify_password(user.password, password):
        if not user.mfa_enabled:
            print("MFA not enabled")
            return
        for i in range(config.MAX_FAILED_TOTP_ATTEMPTS):
            print(f"TOTP attempt {i + 1} failed")
            record_failed_attempts(user)
            log_event("WRONG_TOTP", username, ip)
            lockout_duration = get_lockout_duration(user, True)
            if lockout_duration is not None:
                lock_user(user, lockout_duration)
                log_event("TOTP_LOCKED", username, ip)
                print(f"Account locked for {lockout_duration} seconds after {i+1} attempts")
                break


def simulate_rate_limit():
    for i in range(config.MAX_REQUESTS_PER_WINDOW + 1):
        record_request(ip)
        if is_rate_limited(ip):
            print(f"Rate limited after {i + 1} requests")
            log_event("RATE_LIMITED", "UNKNOWN", ip)
            break
