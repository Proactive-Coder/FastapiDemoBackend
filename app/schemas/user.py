from pydantic import BaseModel, EmailStr, field_validator, ConfigDict
from typing import Optional
from datetime import datetime
import re


# ── Validators ────────────────────────────────────────────────────────────────

PASSWORD_REGEX = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,64}$"
)
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_-]{3,30}$")

class UserRegister(BaseModel):
    email:EmailStr
    password:str
    confirm_password:str
    username:str
    phone:str
    full_name:str

    @field_validator("password")
    @classmethod
    def validate_password(cls,v:str)->str:
        if not PASSWORD_REGEX.match(v):
            raise ValueError(
                "Password must be 8–64 characters and include at least one "
                "uppercase letter, one lowercase letter, one digit, and one "
                "special character (@$!%*?&)."
            )
        return v
    
    @field_validator("confirm_password")
    @classmethod
    def validate_confirm_password(cls,v:str,info)->str:
        password= info.data.get("password")
        if v != password:
            raise ValueError("Passwords don't Match")
        return v
    
    @field_validator("username")
    @classmethod
    def validate_username(cls,v:str)->str:
        if not USERNAME_REGEX.match(v):
            raise ValueError(
                "Username must be 3–30 characters and contain only letters, numbers, underscores, or hyphens."
            )
        return v.lower()

# ------------------------------------------------login--------------------------

class UserLogin(BaseModel):
    identifier: str
    password:str

# ── Token Responses ───────────────────────────────────────────────────────────

class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int   # seconds until access token expires
 
 
class TokenRefresh(BaseModel):
    refresh_token: str
 
 
class AccessToken(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


# ── User Responses ────────────────────────────────────────────────────────────

class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
 
    id: str
    email: str
    username: str
    full_name: Optional[str]
    is_active: bool
    is_verified: bool
    created_at: datetime
 
 
class UserPublic(BaseModel):
    """Safe public profile (no sensitive fields)."""
    model_config = ConfigDict(from_attributes=True)
 
    id: str
    username: str
    full_name: Optional[str]
    created_at: datetime
 
 
# ── Error Responses ───────────────────────────────────────────────────────────

class ErrorDetail(BaseModel):
    field: Optional[str] = None
    message: str
 
 
class ErrorResponse(BaseModel):
    detail: str
    errors: Optional[list[ErrorDetail]] = None
 


    

