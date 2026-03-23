from database import init_db, db
from password_utils import hash_password, verify_password
from totp_utils import generate_totp_secret, verify_totp
from models import User

# Initialize DB
init_db()

def create_user():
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

def authenticate_user():
    username = input("Enter username: ")
    password = input("Enter password: ")

    user = db.session.execute(db.select(User).where(User.username == username)).scalar()

    if user and verify_password(user.password_hash, password):
        if user.mfa_enabled:
            token = input("Enter TOTP: ")
            if verify_totp(user.totp_secret, token):
                print("Invalid TOTP token")
            else:
                print("Not verified")
    else:
        print('Credentials incorrect, try again')
        authenticate_user()




