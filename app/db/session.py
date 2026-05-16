from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, DeclarativeBase
from app.config import settings


# ── Engine ────────────────────────────────────────────────────────────────────
connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    # Required for SQLite to work with multiple threads
    connect_args = {"check_same_thread": False}
 
engine = create_engine(settings.DATABASE_URL,connect_args=connect_args,)
    # For PostgreSQL, use a connection pool:
    # pool_size=10, max_overflow=20, pool_pre_ping=True

 
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
 
 
# ── Base Model ────────────────────────────────────────────────────────────────
class Base(DeclarativeBase):
    pass
 
 
# ── Dependency ────────────────────────────────────────────────────────────────
def get_db():
    """Yield a DB session and ensure it's closed after the request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
 