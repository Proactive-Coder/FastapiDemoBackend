from datetime import datetime,timedelta,timezone
from typing import Union,Any
from jose import jwt, JWTError
import bcrypt
from app.config import settings

# Password Hashing

def hash_password(password:str)->str:
    salt=bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode('utf-8'),salt).decode('utf-8')

# password verify

def verify_password(plain_password:str,hashed_password:str)->bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'),hashed_password.encode('utf-8'))


# ── JWT Tokens ────────────────────────────────────────────────────────────────
def create_access_token(subject: Union[str, Any]) -> str:
    """Create a short-lived JWT access token."""
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    payload = {
        "sub": str(subject),
        "exp": expire,
        "type": "access",
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
 
 
def create_refresh_token(subject: Union[str, Any]) -> str:
    """Create a long-lived JWT refresh token."""
    expire = datetime.now(timezone.utc) + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )
    payload = {
        "sub": str(subject),
        "exp": expire,
        "type": "refresh",
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
 
 
def decode_token(token: str) -> dict:
    """
    Decode and validate a JWT token.
    Raises JWTError on failure (invalid / expired / tampered).
    """
    return jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
    )
 