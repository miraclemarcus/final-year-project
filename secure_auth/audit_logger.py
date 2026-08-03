from time import time
from models import Auditlog
from database import db


def log_event(event, username, ip):
    new_log = Auditlog(
        username=username,
        event_type=event,
        ip_address=ip,
        timestamp=int(time()),
    )

    db.session.add(new_log)
    db.session.commit()