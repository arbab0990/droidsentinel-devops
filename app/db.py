"""Database configuration and scan persistence using SQLAlchemy."""
from __future__ import annotations

from datetime import datetime, timezone
import os
from typing import Generator

from sqlalchemy import DateTime, Float, Integer, String, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def get_database_url() -> str:
    """Read DATABASE_URL or fall back to local SQLite for standalone unit tests."""
    return os.environ.get('DATABASE_URL', 'sqlite:///./local_scans.db')


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    """Persisted static APK scan summary."""

    __tablename__ = 'scan_records'

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False, default='unknown')
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    permissions_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    api_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


def create_db_engine(database_url: str | None = None):
    """Create a SQLAlchemy engine with SQLite thread-safety handled cleanly."""
    url = database_url or get_database_url()
    connect_args = {'check_same_thread': False} if url.startswith('sqlite') else {}
    return create_engine(url, pool_pre_ping=True, connect_args=connect_args)


engine = create_db_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def init_db(target_engine=None) -> None:
    """Create database tables if they do not exist."""
    Base.metadata.create_all(bind=target_engine or engine)


def check_db(target_engine=None) -> bool:
    """Verify live database connectivity for /health probes."""
    active_engine = target_engine or engine
    try:
        with active_engine.connect() as conn:
            conn.execute(text('SELECT 1'))
        return True
    except Exception:
        return False


def get_session() -> Generator[Session, None, None]:
    """Yield a request-scoped database session."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
