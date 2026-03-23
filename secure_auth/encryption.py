
import os
from dotenv import load_dotenv
from cryptography.fernet import Fernet

load_dotenv()
key = os.getenv('FERNET_KEY').encode()
cipher = Fernet(key)
