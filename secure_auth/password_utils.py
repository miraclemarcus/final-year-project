from werkzeug.security import generate_password_hash, check_password_hash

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