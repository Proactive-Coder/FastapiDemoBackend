"""
Integration tests for the auth endpoints.
Run with: pytest tests/ -v
"""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.main import app
from app.db.session import Base, get_db

# ── In-memory SQLite for tests ────────────────────────────────────────────────
TEST_DATABASE_URL = "sqlite:///./test.db"
engine = create_engine(TEST_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base.metadata.create_all(bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db

client = TestClient(app)

# ── Fixtures ──────────────────────────────────────────────────────────────────
VALID_USER = {
    "email": "test@example.com",
    "username": "testuser",
    "full_name": "Test User",
    "password": "Secure@123",
    "confirm_password": "Secure@123",
}


@pytest.fixture(autouse=True)
def clean_db():
    """Reset tables before each test."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


# ── Registration Tests ────────────────────────────────────────────────────────
class TestRegister:
    def test_register_success(self):
        res = client.post("/api/v1/auth/register", json=VALID_USER)
        assert res.status_code == 201
        data = res.json()
        assert data["email"] == VALID_USER["email"]
        assert data["username"] == VALID_USER["username"]
        assert "hashed_password" not in data  # Never expose this

    def test_register_duplicate_email(self):
        client.post("/api/v1/auth/register", json=VALID_USER)
        res = client.post("/api/v1/auth/register", json=VALID_USER)
        assert res.status_code == 409
        assert "email" in res.json()["detail"].lower()

    def test_register_weak_password(self):
        payload = {**VALID_USER, "password": "weak", "confirm_password": "weak"}
        res = client.post("/api/v1/auth/register", json=payload)
        assert res.status_code == 422

    def test_register_password_mismatch(self):
        payload = {**VALID_USER, "confirm_password": "Different@123"}
        res = client.post("/api/v1/auth/register", json=payload)
        assert res.status_code == 422

    def test_register_invalid_email(self):
        payload = {**VALID_USER, "email": "not-an-email"}
        res = client.post("/api/v1/auth/register", json=payload)
        assert res.status_code == 422


# ── Login Tests ───────────────────────────────────────────────────────────────
class TestLogin:
    def setup_method(self):
        client.post("/api/v1/auth/register", json=VALID_USER)

    def test_login_with_email(self):
        res = client.post(
            "/api/v1/auth/login",
            json={"identifier": VALID_USER["email"], "password": VALID_USER["password"]},
        )
        assert res.status_code == 200
        data = res.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"

    def test_login_with_username(self):
        res = client.post(
            "/api/v1/auth/login",
            json={"identifier": VALID_USER["username"], "password": VALID_USER["password"]},
        )
        assert res.status_code == 200

    def test_login_wrong_password(self):
        res = client.post(
            "/api/v1/auth/login",
            json={"identifier": VALID_USER["email"], "password": "WrongPass@1"},
        )
        assert res.status_code == 401

    def test_login_nonexistent_user(self):
        res = client.post(
            "/api/v1/auth/login",
            json={"identifier": "ghost@example.com", "password": "SomePass@1"},
        )
        assert res.status_code == 401


# ── Protected Route Tests ─────────────────────────────────────────────────────
class TestMe:
    def _get_token(self):
        client.post("/api/v1/auth/register", json=VALID_USER)
        res = client.post(
            "/api/v1/auth/login",
            json={"identifier": VALID_USER["email"], "password": VALID_USER["password"]},
        )
        return res.json()["access_token"]

    def test_me_success(self):
        token = self._get_token()
        res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert res.status_code == 200
        assert res.json()["email"] == VALID_USER["email"]

    def test_me_no_token(self):
        res = client.get("/api/v1/auth/me")
        assert res.status_code == 403  # HTTPBearer returns 403 when no token

    def test_me_invalid_token(self):
        res = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer bad.token.here"})
        assert res.status_code == 401