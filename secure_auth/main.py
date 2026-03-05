from database import init_db, db
from password_utils import hash_password
from totp_utils import generate_totp_secret
from models import User

# Initialize DB
init_db()

# Create a single new user
username = "testuser"
password = "Password123!"
hashed_pw = hash_password(password)
totp_secret = generate_totp_secret()
mfa_enabled = True

# Insert user into DB
new_user = User(
    username=username,
    password_hash=hashed_pw,
    totp_secret=totp_secret,
    mfa_enabled=mfa_enabled
)
db.session.add(new_user)
db.session.commit()

print(f"User {username} created with MFA enabled. TOTP secret: {totp_secret}")