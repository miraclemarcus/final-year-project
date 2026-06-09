from time import time
import config
from database import db

def is_locked_out(user):
    current_time = int(time())
    return current_time < user.lockout_until

def record_failed_attempts(user):
    user.failed_attempts += 1
    db.session.add(user)
    db.session.commit()

def lock_user(user, duration):
    user.lockout_until = int(time()) + duration
    user.failed_attempts = 0
    db.session.add(user)
    db.session.commit()

def get_lockout_duration(user, is_totp=False):
    if is_totp:
        if user.failed_attempts >= config.MAX_FAILED_TOTP_ATTEMPTS:
            return config.TOTP_LOCKOUT_DURATION_SECONDS
        return None
    if user.failed_attempts >= config.MAX_FAILED_ATTEMPTS:
        return config.LOCKOUT_DURATION_SECONDS
    return None