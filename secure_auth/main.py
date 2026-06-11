from database import init_db, app
from auth_service import create_user, authenticate_user

init_db()

with app.app_context():
    create_user()
    # authenticate_user()