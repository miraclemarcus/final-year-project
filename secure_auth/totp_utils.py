import pyotp
from encryption import cipher


def generate_totp_secret() -> str:
    """Generate a new TOTP secret for a user."""
    return pyotp.random_base32()

def verify_totp(secret: str, token: str) -> bool:
    """Verify a TOTP token against the user's secret."""
    totp_secret = cipher.decrypt(secret).decode()
    totp = pyotp.TOTP(totp_secret)
    return totp.verify(token)
