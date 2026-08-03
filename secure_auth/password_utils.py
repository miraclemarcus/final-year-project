from werkzeug.security import generate_password_hash, check_password_hash
import config

def hash_password(password: str) -> str:
    """Return a hashed password using PBKDF2 + SHA256 with a salt."""
    return generate_password_hash(
        password=password,
            method='pbkdf2:sha256',
        salt_length=8
    )

def verify_password(hashed_password: str, password: str) -> bool:
    """Verify a plaintext password against the stored hash."""
    return check_password_hash(pwhash=hashed_password, password= password)

def validate_password(password: str) -> bool:
    return (
        len(password) >= config.MIN_PASSWORD_LENGTH and
        any(c.isupper() for c in password) and
        any(c.islower() for c in password) and
        any(c.isdigit() for c in password) and
        any(c in "!@#$%^&*" for c in password)
    )