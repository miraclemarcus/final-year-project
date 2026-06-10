
from auth_service import create_user

from database import init_db, app
from auth_service import create_user

# init_db()
with app.app_context():
    create_user()

# from models import User
# from time import time
# from database import app, db
#
# with app.app_context():
#     user = db.session.execute(db.select(User).where(User.username == "Miracle2")).scalar()
#     user.lockout_until = int(time()) + 9999
#     db.session.commit()
