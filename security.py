from datetime import datetime, timedelta, UTC
from typing import Optional
from passlib.context import CryptContext
from jose import JWTError, jwt
from pydantic_settings import BaseSettings
from pydantic import ConfigDict

# --- 1. LOAD SETTINGS FROM .env FILE ---
# This class reads your .env file automatically
class Settings(BaseSettings):
    model_config = ConfigDict(env_file=".env", extra='ignore')
    
    # These variables MUST match the keys in your .env file
    SECRET_KEY: str
    ALGORITHM: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int

# Create a single instance of your settings
settings = Settings()


# --- 2. HASHING (No changes here) ---
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)


# --- 3. JWT (Tokens) ---
# Now we use the 'settings' object instead of hard-coded variables

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(UTC) + expires_delta
    else:
        # Read the expiration time from our settings
        expire = datetime.now(UTC) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire})
    
    # Read the KEY and ALGORITHM from our settings
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt

def decode_access_token(token: str):
    try:
        # Read the KEY and ALGORITHM from our settings
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            return None
        return username
    except JWTError:
        return None