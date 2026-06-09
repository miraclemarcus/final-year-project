import pyotp
import qrcode

from database import db
from password_utils import hash_password, verify_password
from totp_utils import generate_totp_secret, verify_totp
from models import User
from cryptography.fernet import Fernet
from encryption import cipher

def create_user():
    username = "testuser"

    existing_user = db.session.execute(db.select(User).where(User.username == username)).scalar()
    if existing_user:
        print(f"User {username} already exists, skipping creation.")
        return

    password = "Password123!"
    hashed_pw = hash_password(password)
    totp_secret = generate_totp_secret()

    new_user = User(
        username=username,
        password_hash=hashed_pw,
        totp_secret=cipher.encrypt(totp_secret.encode()),
        mfa_enabled=True
    )

    totp = pyotp.TOTP(totp_secret)
    uri = totp.provisioning_uri(name=username, issuer_name="Secure Auth FYP")

    qr = qrcode.QRCode()
    qr.add_data(uri)
    qr.make(fit=True)
    print("QR Codes are only valid for 5 minutes.")
    qr.print_ascii(invert=True)

    db.session.add(new_user)
    db.session.commit()
    print(f"User {username} created. TOTP secret: ****")

def authenticate_user():
    login_attempts = 0
    while True:
        if login_attempts > 5:
            break
        username = input("Enter username: ")
        password = input("Enter password: ")

        user = db.session.execute(db.select(User).where(User.username == username)).scalar()

        if user and verify_password(user.password_hash, password):
            if user.mfa_enabled:
                while True:
                    token = input("Enter TOTP: ")
                    if verify_totp(user.totp_secret, token):
                        print("Verified")
                        return
                    else:
                        print("Invalid TOTP token")
        else:
            print('Credentials incorrect, try again')
            login_attempts += 1