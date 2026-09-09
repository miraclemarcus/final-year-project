import secrets
from time import time
import config
from database import db
from models import Session

def has_active_session(user):
    existing = db.session.execute(
        db.select(Session).where(
            Session.user_id == user.id,
            Session.expires_at > int(time())
        )
    ).scalar()

    if existing:
        return True
    return False


def create_session(user):

    token = secrets.token_hex(32)
    expires_at = int(time()) + config.TOKEN_EXPIRATION_SECONDS

    session = Session(user_id = user.id, session_token = token, expires_at = expires_at)
    db.session.add(session)
    db.session.commit()
    return token

def validate_session(token):
    session = db.session.execute(db.select(Session).where(Session.session_token == token)).scalar()

    if not session or session.expires_at < int(time()):
        return None
    return session.user_id

def terminate_session(token):
    session = db.session.execute(db.select(Session).where(Session.session_token == token)).scalar()
    if session:
        db.session.delete(session)
        db.session.commit()
        return True
    return False

def cleanup_expired_sessions():
    sessions = db.session.execute(db.select(Session).where(Session.expires_at < int(time()))).scalars()
    for session in sessions:
        db.session.delete(session)
    db.session.commit()