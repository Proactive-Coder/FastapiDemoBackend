from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.user import (
    UserRegister,
    UserLogin,
    UserResponse,
    Token,
    TokenRefresh,
    AccessToken,
)
from app.services.auth_service import (
    register_user,
    authenticate_user,
    issue_tokens,
    refresh_access_token,
)
from app.api.v1.dependencies import get_current_active_user
from app.models.user import User

router = APIRouter(prefix="/auth", tags=["Authentication"])


# ── POST /auth/register ───────────────────────────────────────────────────────
@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    responses={
        201: {"description": "User successfully created"},
        409: {"description": "Email or username already exists"},
        422: {"description": "Validation error"},
    },
)
def register(payload: UserRegister, db: Session = Depends(get_db)):
    """
    Create a new user account.

    - **email**: valid email address (unique)
    - **username**: 3–30 chars, letters / numbers / _ / - (unique)
    - **password**: min 8 chars, must include upper, lower, digit, special char
    - **confirm_password**: must match password
    """
    user = register_user(db, payload)
    return user


# ── POST /auth/login ──────────────────────────────────────────────────────────
@router.post(
    "/login",
    response_model=Token,
    summary="Login and receive JWT tokens",
    responses={
        200: {"description": "Tokens issued"},
        401: {"description": "Invalid credentials"},
        403: {"description": "Account deactivated"},
    },
)
def login(payload: UserLogin, db: Session = Depends(get_db)):
    """
    Authenticate with email/username + password.
    Returns an **access token** (short-lived) and a **refresh token** (long-lived).

    Use the access token as `Authorization: Bearer <token>` on protected routes.
    """
    user = authenticate_user(db, payload.identifier, payload.password)
    return issue_tokens(user)


# ── POST /auth/refresh ────────────────────────────────────────────────────────
@router.post(
    "/refresh",
    response_model=AccessToken,
    summary="Refresh the access token",
    responses={
        200: {"description": "New access token issued"},
        401: {"description": "Invalid or expired refresh token"},
    },
)
def refresh(payload: TokenRefresh, db: Session = Depends(get_db)):
    """
    Exchange a valid **refresh token** for a fresh **access token**.
    Call this when the access token expires (HTTP 401).
    """
    return refresh_access_token(db, payload.refresh_token)


# ── GET /auth/me ──────────────────────────────────────────────────────────────
@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get the current authenticated user",
    responses={
        200: {"description": "Current user profile"},
        401: {"description": "Missing or invalid token"},
    },
)
def me(current_user: User = Depends(get_current_active_user)):
    """
    Returns the profile of the currently authenticated user.
    Requires a valid Bearer access token.
    """
    return current_user