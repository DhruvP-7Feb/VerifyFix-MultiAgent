"""
SQLAlchemy 2.x database engine & session management.

Supports PostgreSQL in production/local Docker and SQLite for unit tests.
Falls back to disabled/in-memory mode only when ``allow_fallback=True``.
"""

import logging
from contextlib import contextmanager
from typing import Iterator, Optional

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

logger = logging.getLogger("verifyfix.db")


class Base(DeclarativeBase):
    """Declarative base shared by all ORM models and Alembic."""


_engine: Optional[Engine] = None
_session_factory: Optional[sessionmaker[Session]] = None
_fallback_mode: bool = True
_dialect_name: str = "in-memory"


def init_db(
    database_url: str,
    *,
    allow_fallback: bool = True,
    create_tables: bool = False,
) -> bool:
    """
    Initialize the SQLAlchemy engine and verify connectivity.

    Returns True if connected to a real database (PostgreSQL or SQLite),
    or False if running in in-memory fallback mode.
    """
    global _engine, _session_factory, _fallback_mode, _dialect_name

    # Dispose any prior engine cleanly
    if _engine is not None:
        _engine.dispose()
        _engine = None
        _session_factory = None

    try:
        kwargs = {"pool_pre_ping": True, "future": True}
        if database_url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
            if ":memory:" in database_url:
                kwargs["poolclass"] = StaticPool
                kwargs.pop("pool_pre_ping", None)
        else:
            # Fail fast when Postgres is unreachable on startup
            kwargs["connect_args"] = {"connect_timeout": 3}

        engine = create_engine(database_url, **kwargs)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        if create_tables:
            # Import models so Base.metadata is populated
            from db import models  # noqa: F401
            Base.metadata.create_all(bind=engine)

        _engine = engine
        _session_factory = sessionmaker(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        _fallback_mode = False
        _dialect_name = engine.dialect.name
        logger.info(f"Database connected ({_dialect_name}): {engine.url.render_as_string(hide_password=True)}")
        return True

    except Exception as exc:
        if not allow_fallback:
            logger.error(f"Database connection failed and ALLOW_DB_FALLBACK=false: {exc}")
            raise
        logger.warning(f"Database unavailable ({exc}) — running in in-memory fallback mode")
        _engine = None
        _session_factory = None
        _fallback_mode = True
        _dialect_name = "in-memory"
        return False


def is_fallback() -> bool:
    """Return True if operating without a connected database."""
    return _fallback_mode or _session_factory is None


def get_dialect() -> str:
    """Return the active dialect name ('postgresql', 'sqlite', or 'in-memory')."""
    return _dialect_name


def get_engine() -> Optional[Engine]:
    """Return the active SQLAlchemy Engine (or None in fallback mode)."""
    return _engine


def reset_db() -> None:
    """Dispose the active engine and reset module state (used in tests)."""
    global _engine, _session_factory, _fallback_mode, _dialect_name
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
    _fallback_mode = True
    _dialect_name = "in-memory"


@contextmanager
def get_session() -> Iterator[Session]:
    """Yield a transactional SQLAlchemy session."""
    if _session_factory is None:
        raise RuntimeError("Database is not initialized")
    session = _session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
