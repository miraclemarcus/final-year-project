import pyotp

def generate_totp_secret() -> str:
    """Generate a new TOTP secret for a user."""
    return pyotp.random_base32()

def verify_totp(secret: str, token: str) -> bool:
    """Verify a TOTP token against the user's secret."""
    totp = pyotp.TOTP(secret)
    return totp.verify(token)
